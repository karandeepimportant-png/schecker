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
python checker.py
```

## Limits

- It only reads public information (DNS records, the certificate and the home page's headers), the same things any browser or mail server sees. It does not scan ports or try to break in.
- DKIM keys are published under a name chosen by the email provider, so the tool can only try common names. `UNKNOWN` means "not found", not "missing".
- A good score does not prove a business is secure.

## Roadmap

- [x] Command-line checker with score and saved reports
- [ ] Website version
- [ ] Monitoring with email alerts
