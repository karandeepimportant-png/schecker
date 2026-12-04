"""Security Checker: command-line version. The checks themselves live in scanner.py."""

import json
from datetime import datetime
from pathlib import Path

import dns.exception

from scanner import clean_up, looks_like_a_domain, scan

# Saved reports go in a "reports" folder next to this file
REPORTS_FOLDER = Path(__file__).parent / "reports"

NOTE = ("This report only looks at public settings (DNS, the certificate and website headers).\n"
        "It does not test for hacking and doesn't prove a business is secure.")


def format_report(report):
    """Turns the scan results into readable text."""
    lines = ["", "[IP addresses]"]
    lines += ["   " + ip for ip in report["ips"]] or ["   none (the domain may only be used for email)"]

    for result in report["checks"]:
        lines.append("")
        lines.append("[" + result["check"] + "] " + result["title"])
        for detail in result["details"]:
            lines.append("  " + detail)
        if result["record"]:
            lines.append("  Record: " + result["record"])
        lines.append("  Rating: " + result["rating"] + " - " + result["summary"])

    lines += ["", "=== Summary ==="]
    for result in report["checks"]:
        lines.append("  " + result["check"].ljust(8) + result["rating"])
    lines += ["", "  SCORE: " + str(report["score"]) + "/100   GRADE: " + report["grade"]]

    if report["advice"]:
        lines += ["", "What to do (most important first):"]
        lines += ["  - " + item["check"] + ": " + item["text"] for item in report["advice"]]
    else:
        lines += ["", "Nice - everything we checked looks good."]
    return "\n".join(lines)


def save_report(report, text):
    """Saves a readable .txt report and a .json version."""
    REPORTS_FOLDER.mkdir(exist_ok=True)
    checked_at = datetime.fromisoformat(report["checked_at"])
    base_name = report["domain"] + "_" + checked_at.strftime("%Y-%m-%d_%H%M")

    header = ("Security Checker report for " + report["domain"] + "\n"
              "Checked: " + checked_at.strftime("%d %B %Y, %H:%M") + "\n")
    text_file = REPORTS_FOLDER / (base_name + ".txt")
    text_file.write_text(header + text + "\n\n" + NOTE + "\n", encoding="utf-8")

    data = dict(report)
    data["results"] = {result["check"]: result["rating"] for result in report["checks"]}  # quick summary
    (REPORTS_FOLDER / (base_name + ".json")).write_text(json.dumps(data, indent=2), encoding="utf-8")
    return text_file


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
            report = scan(clean_domain)
        except dns.exception.DNSException as error:
            print("A DNS lookup failed (check your internet connection):", error)
        else:
            if not report["exists"]:
                print("That domain does not exist, pls try again!")
            else:
                text = format_report(report)
                print(text)
                print("\nReport saved to:", save_report(report, text))
    else:
        print("Domain registered as incorrect please restart application")
