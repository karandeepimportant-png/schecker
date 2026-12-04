# Security Checker

A command-line tool that checks a domain's **public** security settings and explains the results in plain English.

## What it checks

| Check | Question it answers |
|---|---|
| SPF | Which servers are allowed to send email for this domain? |
| DMARC | What should happen to fake emails that pretend to be from this domain? |
| DKIM | Are the domain's emails digitally signed? |
| HTTPS | Is the website's certificate valid, and when does it expire? |
| Security headers | Does the website ask browsers to use extra protections? |

It then gives a score out of 100, a grade (A to F), the fixes in order of importance, and saves the report to `reports/` as `.txt` and `.json`.

## Example

```
=== Summary ===
  SPF     OK
  DMARC   STRONG
  DKIM    UNKNOWN
  HTTPS   STRONG
  HEADERS WEAK

  SCORE: 76/100   GRADE: B
```

## Run it

Needs Python 3.

```
pip install -r requirements.txt
```

**Command line:** `python checker.py` (also saves the report to `reports/`)

**Website:** `python app.py`, then open http://127.0.0.1:5000

## How it's built

- `scanner.py` is the engine: it runs the checks and returns the results.
- `checker.py` is the command-line version.
- `app.py` is the website (Flask), with pages in `templates/` and styling in `static/`.

## Security of the website

Because anyone can type any domain into the website, it protects itself:

- **SSRF protection:** it only connects to public internet addresses. Domains pointing to private or internal addresses (such as `127.0.0.1`, `10.x`, `192.168.x` or cloud metadata at `169.254.169.254`) are skipped. It connects to the exact address it checked, so DNS rebinding can't swap it, and it follows redirects by hand (HTTPS only, at most 5, each one re-checked).
- **Public DNS only:** lookups go to public resolvers, so internal company names can't be probed.
- **Strict input:** only real domain names are accepted, not raw IP addresses or odd characters.
- **Abuse limits:** 5 scans a minute and 30 an hour per visitor, and at most 4 scans running at once.
- **No code injection:** everything shown on the page, including DNS records from other sites, is escaped.
- **Its own security headers:** a strict Content-Security-Policy, no framing, nosniff and a referrer policy.
- **Debug mode off.** Website scans aren't saved to disk.

## Limits

- It only reads public information (DNS records, the certificate and the home page's headers), the same things any browser or mail server sees. It does not scan ports or try to break in.
- DKIM keys are published under a name chosen by the email provider, so the tool can only try common names. `UNKNOWN` means "not found", not "missing".
- A good score does not prove a business is secure.

## Roadmap

- [x] Command-line checker with score and saved reports
- [x] Website version (runs locally)
- [ ] Put the website online
- [ ] Monitoring with email alerts
