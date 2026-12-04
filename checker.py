import http.client
import io
import json
import re
import socket  # Opens network connections
import ssl  # Handles HTTPS / TLS (the padlock)
import sys
import time
import urllib.error
import urllib.request  # Loads web pages
from datetime import datetime
from pathlib import Path

import certifi  # Up-to-date list of trusted certificate authorities (Windows' own list can be incomplete)
import dns.resolver  # Looks things up in DNS (the internet's phone book)
import dns.exception

# Same trust rules as a normal browser, used for every HTTPS connection
TLS_CONTEXT = ssl.create_default_context(cafile=certifi.where())

# Saved reports go in a "reports" folder next to this file
REPORTS_FOLDER = Path(__file__).parent / "reports"

# Common DKIM "selector" names used by big email providers (Google, Microsoft 365 and others).
# DKIM keys live at <selector>._domainkey.<domain>, and nobody publishes the list of selectors,
# so we can only try the usual ones.
DKIM_SELECTORS = ["google", "selector1", "selector2", "default", "k1", "s1", "s2", "mail", "dkim"]

# What to tell the owner when a check isn't good
ADVICE = {
    "SPF": "Publish an SPF record that lists your mail services and ends in -all (or ~all while testing).",
    "DMARC": "Publish a DMARC record. Start with p=none to watch, then move to p=quarantine or p=reject.",
    "DKIM": "Ask your email provider to turn on DKIM signing (it may already be on under a selector we didn't try).",
    "HTTPS": "Make sure the website has a valid certificate that renews automatically (e.g. Let's Encrypt).",
    "HEADERS": "Ask whoever runs the website to add the missing security headers listed above.",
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

# How many points each rating earns, as a fraction of that check's weight
RATING_POINTS = {"STRONG": 1.0, "OK": 0.75, "UNKNOWN": 0.5, "WEAK": 0.25, "MISSING": 0.0, "BAD": 0.0}

# One piece of a domain name, e.g. "bbc" or "co": letters, digits and hyphens, not starting/ending with "-"
DOMAIN_PATTERN = re.compile(r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?")


def clean_up(domain):
    """Turns things like ' HTTPS://www.Example.com:443/page ' into 'example.com'."""
    domain = domain.replace("﻿", "").strip().lower()  # ﻿ = invisible character some terminals add
    for start in ("https://", "http://"):
        if domain.startswith(start):
            domain = domain[len(start):]
    domain = domain.split("/")[0]  # drop any page path
    domain = domain.split(":")[0]  # drop any port number
    domain = domain.rstrip(".")
    if domain.startswith("www."):  # email settings live on the main domain, not www.
        domain = domain[4:]
    return domain


def looks_like_a_domain(domain):
    """Strict check on what the user typed (never trust user input): only real domain characters."""
    return DOMAIN_PATTERN.fullmatch(domain) is not None


def get_txt_records(name):
    """Returns a list of the TXT notes at this name (an empty list if there are none)."""
    try:
        answers = dns.resolver.resolve(name, "TXT")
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


def lookup_a_records(name):
    """Prints the domain's IP addresses (A records). Returns False if the domain doesn't exist."""
    try:
        answers = dns.resolver.resolve(name, "A")
    except dns.resolver.NXDOMAIN:
        print("That domain does not exist, pls try again!")
        return False
    except dns.resolver.NoAnswer:
        print("\n[IP addresses] none (no A records, the domain may only be used for email)")
        return True
    print("\n[IP addresses]")
    for answer in answers:
        print("  ", answer)
    return True


def check_spf(name):
    """SPF = the list of servers allowed to send email for this domain."""
    print("\n[SPF] Which servers may send this domain's email")
    spf_records = [t for t in get_txt_records(name) if t.lower().startswith("v=spf1")]

    if len(spf_records) == 0:
        print("  Rating: MISSING - no SPF record, so it's easier to fake this domain's email.")
        return "MISSING"

    spf = spf_records[0]
    print("  Record:", spf)

    if len(spf_records) > 1:
        print("  Rating: WEAK - more than one SPF record, which makes SPF fail.")
        return "WEAK"

    ending = spf.split()[-1].lower()
    if ending == "-all":
        print("  Rating: STRONG - email from unlisted servers should be rejected.")
        return "STRONG"
    if ending == "~all":
        print("  Rating: OK - email from unlisted servers is marked suspicious, not rejected.")
        return "OK"
    if "redirect=" in spf.lower():
        print("  Rating: OK - the rules are kept in another domain's record (redirect).")
        return "OK"
    print("  Rating: WEAK - email from unlisted servers is not blocked.")
    return "WEAK"


def check_dmarc(name):
    """DMARC = what receivers should do with email that fails SPF/DKIM checks."""
    print("\n[DMARC] What happens to fake emails")
    records = [t for t in get_txt_records("_dmarc." + name) if t.lower().startswith("v=dmarc1")]

    if len(records) == 0:
        print("  Rating: MISSING - no DMARC record, so receivers aren't told to block fakes.")
        return "MISSING"

    record = records[0]
    print("  Record:", record)

    policy = (get_tag(record, "p") or "").lower()

    if policy == "reject":
        print("  Rating: STRONG - fake emails should be rejected.")
        return "STRONG"
    if policy == "quarantine":
        print("  Rating: OK - fake emails should go to spam.")
        return "OK"
    print("  Rating: WEAK - policy is 'none', so fakes are only reported, not blocked.")
    return "WEAK"


def check_dkim(name):
    """DKIM = a digital signature on each email, proving it's genuine and unchanged."""
    print("\n[DKIM] Are emails signed")
    found = []
    empty_key = False
    for selector in DKIM_SELECTORS:
        for text in get_txt_records(selector + "._domainkey." + name):
            key = get_tag(text, "p")
            if key:  # a real key
                found.append(selector)
                break
            if key == "":  # 'p=' with nothing after it = "we don't sign email"
                empty_key = True

    if found:
        print("  Rating: OK - DKIM key found (selector: " + ", ".join(found) + ").")
        return "OK"
    if empty_key:
        print("  Rating: OK - the domain publishes an empty key, meaning it sends no signed email")
        print("          (normal for domains that don't send email at all).")
        return "OK"
    print("  Rating: UNKNOWN - no key under the common names. It may still exist under another name.")
    return "UNKNOWN"


def check_https(name):
    """Connects like a browser would and checks the website's certificate (the padlock)."""
    print("\n[HTTPS] Is the website's padlock certificate valid")
    for host in (name, "www." + name):  # some sites only answer on www.
        try:
            with socket.create_connection((host, 443), timeout=5) as connection:
                with TLS_CONTEXT.wrap_socket(connection, server_hostname=host) as tls:
                    cert = tls.getpeercert()
        except ssl.SSLCertVerificationError as error:
            print("  Checked:", host)
            print("  Rating: BAD - browsers will show a warning:", error.verify_message)
            return "BAD"
        except OSError:  # no website, refused, or timed out: try the next host
            continue

        days_left = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
        issuer = dict(part[0] for part in cert["issuer"]).get("organizationName", "unknown")
        print("  Checked:", host)
        print("  Issued by:", issuer)
        print("  Expires in:", days_left, "days")

        if days_left > 30:
            print("  Rating: STRONG - valid, and not expiring soon.")
            return "STRONG"
        if days_left > 14:
            print("  Rating: OK - valid, but renews within a month. Make sure auto-renewal works.")
            return "OK"
        print("  Rating: WEAK - expires within 2 weeks. Visitors will get warnings if it lapses.")
        return "WEAK"

    print("  Rating: MISSING - couldn't make an HTTPS connection (no website, or HTTPS not set up).")
    return "MISSING"


def fetch_homepage_headers(name):
    """Loads the home page over HTTPS (following redirects) and returns (final address, headers)."""
    for host in (name, "www." + name):
        request = urllib.request.Request("https://" + host + "/", headers={"User-Agent": "SecurityChecker/0.1"})
        try:
            with urllib.request.urlopen(request, timeout=8, context=TLS_CONTEXT) as response:
                return response.geturl(), response.headers
        except urllib.error.HTTPError as error:  # error pages (403, 404...) still send headers
            return error.geturl(), error.headers
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError):
            continue  # couldn't load it: try the next host
    return None, None


def check_headers(name):
    """Checks which security headers the website sends to browsers."""
    print("\n[Security headers] Extra protection the website asks browsers to use")
    address, headers = fetch_homepage_headers(name)
    if headers is None:
        print("  Rating: N/A - couldn't load the website over HTTPS, so headers weren't checked.")
        return "N/A"

    print("  Checked:", address)
    csp = headers.get("Content-Security-Policy", "")
    present = 0
    for header, meaning in SECURITY_HEADERS:
        has_it = headers.get(header) is not None
        if header == "X-Frame-Options" and "frame-ancestors" in csp.lower():
            has_it = True  # the newer way of doing the same job
        if has_it:
            present += 1
        print("  " + ("[yes] " if has_it else "[NO]  ") + header + " - " + meaning)

    if present == len(SECURITY_HEADERS):
        print("  Rating: STRONG - all", present, "headers are set.")
        return "STRONG"
    if present >= 3:
        print("  Rating: OK -", present, "of", len(SECURITY_HEADERS), "headers are set.")
        return "OK"
    print("  Rating: WEAK - only", present, "of", len(SECURITY_HEADERS), "headers are set.")
    return "WEAK"


def work_out_score(results):
    """Turns the ratings into a score out of 100 and a letter grade. Checks rated N/A are left out."""
    earned = 0.0
    possible = 0
    for check, rating in results.items():
        if rating in RATING_POINTS:
            earned += WEIGHTS[check] * RATING_POINTS[rating]
            possible += WEIGHTS[check]
    score = round(100 * earned / possible) if possible else 0

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def print_summary(results, score, grade):
    print("\n=== Summary ===")
    for check, rating in results.items():
        print("  " + check.ljust(8) + rating)
    print("\n  SCORE: " + str(score) + "/100   GRADE: " + grade)

    to_fix = [check for check, rating in results.items() if rating in ("MISSING", "WEAK", "UNKNOWN", "BAD")]
    if len(to_fix) == 0:
        print("\nNice - everything we checked looks good.")
        return
    print("\nWhat to do (most important first):")
    to_fix.sort(key=lambda check: WEIGHTS[check], reverse=True)
    for check in to_fix:
        print("  - " + check + ": " + ADVICE[check])


class CopyOutput:
    """Sends printed text to the screen AND keeps a copy, so the report can be saved to a file."""

    def __init__(self, screen):
        self.screen = screen
        self.copy = io.StringIO()

    def write(self, text):
        self.screen.write(text)
        self.copy.write(text)

    def flush(self):
        self.screen.flush()


def save_report(domain, checked_at, report_text, results, score, grade):
    """Saves a readable .txt report and a .json version (for the website/monitoring later)."""
    REPORTS_FOLDER.mkdir(exist_ok=True)
    base_name = domain + "_" + checked_at.strftime("%Y-%m-%d_%H%M")

    text_file = REPORTS_FOLDER / (base_name + ".txt")
    header = "Security Checker report for " + domain + "\nChecked: " + checked_at.strftime("%d %B %Y, %H:%M") + "\n"
    note = ("\nThis report only looks at public settings (DNS, the certificate and website headers).\n"
            "It does not test for hacking and doesn't prove a business is secure.\n")
    text_file.write_text(header + report_text + note, encoding="utf-8")

    json_file = REPORTS_FOLDER / (base_name + ".json")
    data = {
        "domain": domain,
        "checked_at": checked_at.isoformat(timespec="seconds"),
        "score": score,
        "grade": grade,
        "results": results,
    }
    json_file.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return text_file


def run_checks(domain):
    """Runs every check, prints the report and saves it."""
    checked_at = datetime.now()
    recorder = CopyOutput(sys.stdout)
    sys.stdout = recorder  # from here on, everything printed is also copied
    try:
        if not lookup_a_records(domain):
            return
        results = {
            "SPF": check_spf(domain),
            "DMARC": check_dmarc(domain),
            "DKIM": check_dkim(domain),
            "HTTPS": check_https(domain),
            "HEADERS": check_headers(domain),
        }
        score, grade = work_out_score(results)
        print_summary(results, score, grade)
    finally:
        sys.stdout = recorder.screen  # stop copying

    saved_to = save_report(domain, checked_at, recorder.copy.getvalue(), results, score, grade)
    print("\nReport saved to:", saved_to)


print("=== Security Checker ===")  # This is what the user sees
domain = input("What domain are you using? ")  # Asks the user to define the domain
print("Checking...")  # makes it look cool lol
clean_domain = clean_up(domain)  # lowercase, no spaces, no http://, www., ports or /page bits
print("So your domain is.. ", clean_domain)

if not looks_like_a_domain(clean_domain):
    print("That doesn't look like a domain (example: bbc.co.uk). Please restart.")
else:
    domainverify = input("Correct? Reply YES or NO ")  # double check before looking anything up
    domainchecking = domainverify.strip().lower()  # allows YES, yes, Yes...
    if domainchecking == "yes":
        print("Domain verified.. Proceeding..")
        try:
            run_checks(clean_domain)
        except dns.exception.DNSException as error:
            print("A DNS lookup failed (check your internet connection):", error)
    else:
        print("Domain registered as incorrect please restart application")
