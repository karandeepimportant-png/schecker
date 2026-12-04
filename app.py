"""Security Checker: website version.

Run it locally with:  python app.py   then open http://127.0.0.1:5000
The checks themselves live in scanner.py (shared with the command-line version).
"""

import threading
import time
from collections import defaultdict, deque

import dns.exception
from flask import Flask, render_template, request

import scanner

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 4 * 1024  # the form only needs a domain name; refuse big uploads

# ---------- abuse limits ----------
# Each visitor (IP address) may run at most this many scans per time window.
RATE_LIMITS = [(5, 60), (30, 60 * 60)]  # (scans, seconds): 5 a minute, 30 an hour
_scan_history = defaultdict(deque)
_history_lock = threading.Lock()

# At most this many scans run at the same time on the whole server
_scan_slots = threading.BoundedSemaphore(4)


def visitor_ip():
    # NOTE: when hosted behind a proxy/load balancer this must be changed to read the proxy's
    # trusted header, otherwise every visitor shares one limit.
    return request.remote_addr or "unknown"


def allowed_to_scan(ip):
    """True (and records the scan) if this visitor is under every rate limit."""
    now = time.monotonic()
    longest_window = max(window for _limit, window in RATE_LIMITS)
    with _history_lock:
        times = _scan_history[ip]
        while times and now - times[0] > longest_window:
            times.popleft()
        for limit, window in RATE_LIMITS:
            if sum(1 for t in times if now - t < window) >= limit:
                return False
        times.append(now)

        # Forget visitors we haven't seen for a while, so memory can't grow forever
        if len(_scan_history) > 10_000:
            for old_ip in [k for k, v in _scan_history.items() if not v or now - v[-1] > longest_window]:
                del _scan_history[old_ip]
        return True


# ---------- our own security headers (practise what we preach) ----------

@app.after_request
def add_security_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Strict-Transport-Security"] = "max-age=31536000"  # only takes effect over HTTPS
    response.headers["Cache-Control"] = "no-store"
    return response


# ---------- pages ----------

@app.get("/")
def home():
    return render_template("index.html")


@app.post("/scan")
def scan_page():
    typed = request.form.get("domain", "")[:300]
    domain = scanner.clean_up(typed)
    if not scanner.looks_like_a_domain(domain):
        return render_template("index.html", error="That doesn't look like a domain. Try something like bbc.co.uk.",
                               typed=typed), 400

    if not allowed_to_scan(visitor_ip()):
        return render_template("index.html", error="Too many scans. Please wait a minute and try again.",
                               typed=typed), 429

    if not _scan_slots.acquire(blocking=False):
        return render_template("index.html", error="The checker is busy right now. Please try again in a moment.",
                               typed=typed), 503
    try:
        report = scanner.scan(domain)
    except dns.exception.DNSException:
        return render_template("index.html", error="A DNS lookup failed. Please try again.", typed=typed), 502
    finally:
        _scan_slots.release()

    if not report["exists"]:
        return render_template("index.html", error=domain + " doesn't exist. Check the spelling.", typed=typed), 404
    return render_template("results.html", report=report)


if __name__ == "__main__":
    # 127.0.0.1 = only this laptop can open it. debug stays OFF (debug mode lets visitors run code).
    app.run(host="127.0.0.1", port=5000, debug=False)
