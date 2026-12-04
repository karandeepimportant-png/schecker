"""Security Checker engine.

Runs every check on a domain and RETURNS the results as plain Python data (no printing),
so the command-line tool and the website can both use it.

Safety rules built in (important once strangers can type any domain into the website):
- DNS questions go to public resolvers, so internal company names can't be looked up.
- Before connecting to a website, every IP address it points to must be a public internet address.
  Private/internal addresses (127.0.0.1, 10.x, 192.168.x, cloud metadata 169.254.x...) are refused.
  This blocks SSRF: tricking our server into connecting to things only it can reach.
- We connect to the exact IP we checked (no second lookup), which blocks "DNS rebinding" tricks.
- Redirects are followed by hand, at most 5, HTTPS only, and each new address is checked again.
"""

import http.client
import ipaddress
import re
import socket
import ssl
import time
from datetime import datetime
from urllib.parse import urljoin, urlsplit

import certifi  # Up-to-date list of trusted certificate authorities (Windows' own list can be incomplete)
import dns.exception
import dns.resolver

# Same trust rules as a normal browser, used for every HTTPS connection
TLS_CONTEXT = ssl.create_default_context(cafile=certifi.where())

# Public DNS resolvers (Cloudflare, Google, Quad9) instead of the local network's one
RESOLVER = dns.resolver.Resolver(configure=False)
RESOLVER.nameservers = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
RESOLVER.timeout = 3
RESOLVER.lifetime = 6

USER_AGENT = "SecurityChecker/0.2 (public settings check)"
MAX_REDIRECTS = 5

# Common DKIM "selector" names used by big email providers (Google, Microsoft 365 and others).
# DKIM keys live at <selector>._domainkey.<domain>, and nobody publishes the list of selectors,
# so we can only try the usual ones.
DKIM_SELECTORS = ["google", "selector1", "selector2", "default", "k1", "s1", "s2", "mail", "dkim"]

TITLES = {
    "SPF": "Which servers may send this domain's email",
    "DMARC": "What happens to fake emails",
    "DKIM": "Are emails signed",
    "HTTPS": "Is the website's padlock certificate valid",
    "HEADERS": "Extra protection the website asks browsers to use",
}

# What to tell the owner when a check isn't good
ADVICE = {
    "SPF": "Publish an SPF record that lists your mail services and ends in -all (or ~all while testing).",
    "DMARC": "Publish a DMARC record. Start with p=none to watch, then move to p=quarantine or p=reject.",
    "DKIM": "Ask your email provider to turn on DKIM signing (it may already be on under a selector we didn't try).",
    "HTTPS": "Make sure the website has a valid certificate that renews automatically (e.g. Let's Encrypt).",
    "HEADERS": "Ask whoever runs the website to add the missing security headers.",
}

# Security headers: extra instructions a website gives the browser to protect visitors
SECURITY_HEADERS = [
    ("Strict-Transport-Security", "forces browsers to always use HTTPS"),
    ("Content-Security-Policy", "limits which scripts can run (helps stop XSS attacks)"),
    ("X-Content-Type-Options", "stops browsers guessing file types"),
    ("X-Frame-Options", "stops other sites hiding yours inside theirs (clickjacking)"),
    ("Referrer-Policy", "limits what page addresses are shared with other sites"),
]

# How much each check counts towards the score out of 100 (email checks matter most for spoofing)
WEIGHTS = {"SPF": 20, "DMARC": 25, "DKIM": 15, "HTTPS": 25, "HEADERS": 15}

# How many points each rating earns, as a fraction of that check's weight. N/A is left out of the score.
RATING_POINTS = {"STRONG": 1.0, "OK": 0.75, "UNKNOWN": 0.5, "WEAK": 0.25, "MISSING": 0.0, "BAD": 0.0}

# Ratings that need fixing
NEEDS_FIXING = ("MISSING", "WEAK", "UNKNOWN", "BAD")

# A real domain name: labels of letters, digits and hyphens, ending in a label that starts with a letter
# (so raw IP addresses like 127.0.0.1 are refused)
DOMAIN_PATTERN = re.compile(r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?")


# ---------- input ----------

def clean_up(domain):
    """Turns things like ' HTTPS://www.Example.com:443/page ' into 'example.com'."""
    domain = domain.replace("﻿", "").strip().lower()  # ﻿ = invisible character some terminals add
    for start in ("https://", "http://"):
        if domain.startswith(start):
            domain = domain[len(start):]
    domain = domain.split("/")[0]  # drop any page path
    domain = domain.split("?")[0]
    domain = domain.split("@")[-1]  # drop any 'user@' part
    domain = domain.split(":")[0]  # drop any port number
    domain = domain.rstrip(".")
    if domain.startswith("www."):  # email settings live on the main domain, not www.
        domain = domain[4:]
    return domain


def looks_like_a_domain(domain):
    """Strict check on what was typed (never trust user input): only real domain characters."""
    return DOMAIN_PATTERN.fullmatch(domain) is not None


# ---------- DNS helpers ----------

def get_txt_records(name):
    """Returns a list of the TXT notes at this name (an empty list if there are none)."""
    try:
        answers = RESOLVER.resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    texts = []
    for answer in answers:
        # Long TXT records come in chunks; glue them back together
        texts.append(b"".join(answer.strings).decode(errors="replace"))
    return texts


def get_tag(record, tag):
    """Reads one 'tag=value' part from a record like 'v=DMARC1; p=reject'. Returns None if it's not there."""
    for part in record.split(";"):
        part = part.strip()
        if part.lower().startswith(tag + "="):
            return part[len(tag) + 1:].strip()
    return None


def lookup_ips(name):
    """The domain's IP addresses (A records). None if the domain doesn't exist."""
    try:
        answers = RESOLVER.resolve(name, "A")
    except dns.resolver.NXDOMAIN:
        return None
    except dns.resolver.NoAnswer:
        return []
    return [answer.address for answer in answers]


def pick_public_ip(host):
    """SSRF guard. Returns (ip, None) if every address of this host is on the public internet,
    otherwise (None, "internal") or (None, "no address")."""
    ips = lookup_ips(host)
    if not ips:
        return None, "no address"
    for ip in ips:
        if not ipaddress.ip_address(ip).is_global:
            return None, "internal"
    return ips[0], None


# ---------- safe connections (always to the IP we checked) ----------

def open_tls(host, ip):
    """Opens an HTTPS (TLS) connection to this exact IP, checking the certificate is valid for `host`."""
    raw = socket.create_connection((ip, 443), timeout=5)
    try:
        return TLS_CONTEXT.wrap_socket(raw, server_hostname=host)
    except BaseException:
        raw.close()
        raise


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """An HTTPS connection that goes to an IP we already checked, instead of looking the name up again."""

    def __init__(self, host, ip):
        super().__init__(host, 443, timeout=8, context=TLS_CONTEXT)
        self.pinned_ip = ip

    def connect(self):
        self.sock = open_tls(self.host, self.pinned_ip)


def make_result(check, rating, summary, details=None, record=None):
    return {
        "check": check,
        "title": TITLES[check],
        "rating": rating,
        "summary": summary,
        "details": details or [],
        "record": record,
    }


# ---------- the checks ----------

def check_spf(domain):
    """SPF = the list of servers allowed to send email for this domain."""
    spf_records = [t for t in get_txt_records(domain) if t.lower().startswith("v=spf1")]
    if len(spf_records) == 0:
        return make_result("SPF", "MISSING", "No SPF record, so it's easier to fake this domain's email.")

    spf = spf_records[0]
    if len(spf_records) > 1:
        return make_result("SPF", "WEAK", "More than one SPF record, which makes SPF fail.", record=spf)

    ending = spf.split()[-1].lower()
    if ending == "-all":
        return make_result("SPF", "STRONG", "Email from unlisted servers should be rejected.", record=spf)
    if ending == "~all":
        return make_result("SPF", "OK", "Email from unlisted servers is marked suspicious, not rejected.", record=spf)
    if "redirect=" in spf.lower():
        return make_result("SPF", "OK", "The rules are kept in another domain's record (redirect).", record=spf)
    return make_result("SPF", "WEAK", "Email from unlisted servers is not blocked.", record=spf)


def check_dmarc(domain):
    """DMARC = what receivers should do with email that fails SPF/DKIM checks."""
    records = [t for t in get_txt_records("_dmarc." + domain) if t.lower().startswith("v=dmarc1")]
    if len(records) == 0:
        return make_result("DMARC", "MISSING", "No DMARC record, so receivers aren't told to block fakes.")

    record = records[0]
    policy = (get_tag(record, "p") or "").lower()
    if policy == "reject":
        return make_result("DMARC", "STRONG", "Fake emails should be rejected.", record=record)
    if policy == "quarantine":
        return make_result("DMARC", "OK", "Fake emails should go to spam.", record=record)
    return make_result("DMARC", "WEAK", "Policy is 'none', so fakes are only reported, not blocked.", record=record)


def check_dkim(domain):
    """DKIM = a digital signature on each email, proving it's genuine and unchanged."""
    found = []
    empty_key = False
    for selector in DKIM_SELECTORS:
        for text in get_txt_records(selector + "._domainkey." + domain):
            key = get_tag(text, "p")
            if key:  # a real key
                found.append(selector)
                break
            if key == "":  # 'p=' with nothing after it = "we don't sign email"
                empty_key = True

    if found:
        return make_result("DKIM", "OK", "DKIM key found (selector: " + ", ".join(found) + ").")
    if empty_key:
        return make_result("DKIM", "OK", "The domain publishes an empty key, meaning it sends no signed email "
                                         "(normal for domains that don't send email at all).")
    return make_result("DKIM", "UNKNOWN", "No key under the common names. It may still exist under another name.")


def check_https(domain):
    """Connects like a browser would and checks the website's certificate (the padlock)."""
    skipped_internal = False
    for host in (domain, "www." + domain):  # some sites only answer on www.
        ip, problem = pick_public_ip(host)
        if problem == "internal":
            skipped_internal = True
            continue
        if ip is None:
            continue
        try:
            with open_tls(host, ip) as tls:
                cert = tls.getpeercert()
        except ssl.SSLCertVerificationError as error:
            return make_result("HTTPS", "BAD", "Browsers will show a warning: " + str(error.verify_message) + ".",
                               ["Checked: " + host])
        except OSError:  # no website, refused, or timed out: try the next host
            continue

        days_left = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
        issuer = dict(part[0] for part in cert["issuer"]).get("organizationName", "unknown")
        details = ["Checked: " + host, "Issued by: " + issuer, "Expires in: " + str(days_left) + " days"]
        if days_left > 30:
            return make_result("HTTPS", "STRONG", "Valid, and not expiring soon.", details)
        if days_left > 14:
            return make_result("HTTPS", "OK", "Valid, but renews within a month. Make sure auto-renewal works.", details)
        return make_result("HTTPS", "WEAK", "Expires within 2 weeks. Visitors will get warnings if it lapses.", details)

    if skipped_internal:
        return make_result("HTTPS", "N/A", "Skipped: the domain points to a private or internal address.")
    return make_result("HTTPS", "MISSING", "Couldn't make an HTTPS connection (no website, or HTTPS not set up).")


def fetch_homepage_headers(domain):
    """Loads the home page over HTTPS, following redirects safely by hand.
    Returns (final address, headers), or (None, None) if nothing could be loaded."""
    for start_host in (domain, "www." + domain):
        url = "https://" + start_host + "/"
        last = (None, None)
        for _ in range(MAX_REDIRECTS + 1):
            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
            # Only follow to normal HTTPS domain names on the normal port
            if parts.scheme != "https" or parts.port not in (None, 443) or not looks_like_a_domain(host):
                break
            ip, _problem = pick_public_ip(host)
            if ip is None:
                break

            connection = PinnedHTTPSConnection(host, ip)
            try:
                path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
                connection.request("GET", path, headers={"User-Agent": USER_AGENT, "Accept": "text/html"})
                response = connection.getresponse()
                status, headers = response.status, response.headers
            except (OSError, http.client.HTTPException, ValueError):
                break
            finally:
                connection.close()

            last = (url, headers)
            location = headers.get("Location")
            if status in (301, 302, 303, 307, 308) and location:
                url = urljoin(url, location)
                continue
            return url, headers

        if last[1] is not None:
            return last
    return None, None


def check_headers(domain):
    """Checks which security headers the website sends to browsers."""
    address, headers = fetch_homepage_headers(domain)
    if headers is None:
        return make_result("HEADERS", "N/A", "Couldn't load the website over HTTPS, so headers weren't checked.")

    csp = headers.get("Content-Security-Policy", "")
    present = 0
    details = ["Checked: " + address]
    for header, meaning in SECURITY_HEADERS:
        has_it = headers.get(header) is not None
        if header == "X-Frame-Options" and "frame-ancestors" in csp.lower():
            has_it = True  # the newer way of doing the same job
        if has_it:
            present += 1
        details.append(("[yes] " if has_it else "[NO]  ") + header + " - " + meaning)

    total = len(SECURITY_HEADERS)
    if present == total:
        return make_result("HEADERS", "STRONG", "All " + str(total) + " headers are set.", details)
    if present >= 3:
        return make_result("HEADERS", "OK", str(present) + " of " + str(total) + " headers are set.", details)
    return make_result("HEADERS", "WEAK", "Only " + str(present) + " of " + str(total) + " headers are set.", details)


# ---------- score ----------

def work_out_score(checks):
    """Turns the ratings into a score out of 100 and a letter grade. Checks rated N/A are left out."""
    earned = 0.0
    possible = 0
    for result in checks:
        if result["rating"] in RATING_POINTS:
            earned += WEIGHTS[result["check"]] * RATING_POINTS[result["rating"]]
            possible += WEIGHTS[result["check"]]
    score = round(100 * earned / possible) if possible else 0

    for minimum, grade in ((90, "A"), (75, "B"), (60, "C"), (40, "D")):
        if score >= minimum:
            return score, grade
    return score, "F"


def scan(domain):
    """Runs every check. Raises ValueError for bad input, and dns.exception.DNSException if DNS fails."""
    domain = clean_up(domain)
    if not looks_like_a_domain(domain):
        raise ValueError("That doesn't look like a domain (example: bbc.co.uk).")

    report = {
        "domain": domain,
        "checked_at": datetime.now().isoformat(timespec="seconds"),
        "exists": True,
        "ips": [],
        "checks": [],
        "score": None,
        "grade": None,
        "advice": [],
    }

    ips = lookup_ips(domain)
    if ips is None:
        report["exists"] = False
        return report
    report["ips"] = ips

    checks = [check_spf(domain), check_dmarc(domain), check_dkim(domain), check_https(domain), check_headers(domain)]
    report["checks"] = checks
    report["score"], report["grade"] = work_out_score(checks)

    to_fix = [c["check"] for c in checks if c["rating"] in NEEDS_FIXING]
    to_fix.sort(key=lambda check: WEIGHTS[check], reverse=True)  # most important first
    report["advice"] = [{"check": check, "text": ADVICE[check]} for check in to_fix]
    return report
