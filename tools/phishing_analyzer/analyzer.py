"""Phishing detection engine. No Flask in here, so it can be tested or reused alone.

Detection rules and scores follow phishing_analyzer.py by Sanketh Subhas:
https://github.com/SankethSubhas/phishing-email-analyzer
"""

import re
import urllib.parse
from datetime import datetime
from email import policy
from email.parser import BytesParser

# ─── Indicators (edit these lists to tune detection) ─────────────────────────

URGENCY_KEYWORDS = [
    "urgent", "immediate", "action required", "verify now", "confirm now",
    "account suspended", "account locked", "unusual activity", "suspicious login",
    "limited time", "expires soon", "final notice", "last chance", "act now",
    "click here immediately", "respond immediately", "within 24 hours",
    "within 48 hours", "your account will be", "failure to respond",
    "security alert", "unauthorized access", "password expired",
]

SUSPICIOUS_KEYWORDS = [
    "click here", "click the link", "click below", "verify your account",
    "confirm your identity", "update your information", "update your details",
    "enter your password", "enter your credentials", "log in to your account",
    "reset your password", "unlock your account", "validate your account",
    "dear customer", "dear user", "dear account holder", "dear valued customer",
    "congratulations you won", "you have been selected", "claim your prize",
    "wire transfer", "bank transfer", "gift card", "bitcoin", "crypto payment",
]

# Tuples rather than sets, so the same email always reports the same match.
TRUSTED_DOMAINS = (
    "google.com", "gmail.com", "microsoft.com", "outlook.com", "apple.com",
    "amazon.com", "paypal.com", "facebook.com", "twitter.com", "linkedin.com",
    "github.com", "dropbox.com", "icloud.com", "yahoo.com", "hotmail.com",
)

SUSPICIOUS_TLDS = (
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".club",
    ".online", ".site", ".info", ".biz", ".click", ".link",
)

URL_SHORTENERS = (
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "short.link",
    "tiny.cc", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
)

DANGEROUS_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".com", ".vbs", ".js", ".jse", ".wsf",
    ".scr", ".pif", ".hta", ".ps1", ".reg", ".msi", ".jar",
}

SUSPICIOUS_EXTENSIONS = {
    ".zip", ".rar", ".7z", ".iso", ".img", ".doc", ".docm",
    ".xls", ".xlsm", ".ppt", ".pptm",
}

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


class NotAnEmailError(ValueError):
    """The uploaded bytes contain no email headers."""


# ─── Helpers ─────────────────────────────────────────────────────────────────

def finding(indicator, detail, severity, score):
    return {"indicator": indicator, "detail": detail, "severity": severity, "score": score}


def extract_domain(address):
    match = re.search(r"@([\w.-]+)", address.lower())
    return match.group(1) if match else ""


def extract_urls(text):
    return re.findall(r"""(?:https?://|www\.)[^\s<>"'}\])]+""", text, re.IGNORECASE)


def get_url_domain(url):
    if not url.lower().startswith("http"):
        url = "http://" + url
    try:
        host = urllib.parse.urlparse(url).hostname or ""
    except ValueError:
        return ""
    return host.removeprefix("www.")


def is_ip_address(domain):
    return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", domain))


def is_shortener(domain):
    return any(domain == s or domain.endswith("." + s) for s in URL_SHORTENERS)


def looks_like(domain, trusted):
    """Typosquatting check: similar to a trusted domain, but not equal to it."""
    if domain == trusted:
        return False
    a, b = domain.split(".")[0], trusted.split(".")[0]
    if len(a) <= 3 or len(b) <= 3:
        return False
    matches = sum(x == y for x, y in zip(a, b))
    return matches / max(len(a), len(b)) > 0.75


def find_lookalike(domain):
    return next((t for t in TRUSTED_DOMAINS if looks_like(domain, t)), None)


# ─── Reading the email ───────────────────────────────────────────────────────

def part_text(part):
    try:
        return part.get_content() or ""
    except (LookupError, UnicodeError):  # unknown or wrong charset
        return (part.get_payload(decode=True) or b"").decode("utf-8", "replace")


def get_body(msg):
    plain, html = "", ""
    for part in msg.walk():
        if part.get_content_type() == "text/plain":
            plain += part_text(part)
        elif part.get_content_type() == "text/html":
            html += part_text(part)
    return plain, html


def get_attachments(msg):
    return [
        {"filename": part.get_filename() or "unknown", "type": part.get_content_type()}
        for part in msg.walk()
        if part.get_content_disposition() == "attachment"
    ]


# ─── Checks ──────────────────────────────────────────────────────────────────

def analyze_headers(msg):
    findings = []
    sender = str(msg.get("From", ""))
    reply_to = str(msg.get("Reply-To", ""))
    return_path = str(msg.get("Return-Path", ""))
    spf = str(msg.get("Received-SPF", ""))
    dkim = str(msg.get("DKIM-Signature", ""))
    dmarc = str(msg.get("Authentication-Results", ""))
    hops = len(msg.get_all("Received") or [])

    from_domain = extract_domain(sender)
    reply_domain = extract_domain(reply_to)
    return_domain = extract_domain(return_path)

    if from_domain and reply_domain and reply_domain != from_domain:
        findings.append(finding("From/Reply-To domain mismatch",
                                f"From: {from_domain} | Reply-To: {reply_domain}", "HIGH", 25))
    if from_domain and return_domain and return_domain != from_domain:
        findings.append(finding("From/Return-Path domain mismatch",
                                f"From: {from_domain} | Return-Path: {return_domain}", "HIGH", 20))

    if "fail" in spf.lower():  # also covers "softfail"
        findings.append(finding("SPF authentication failed",
                                f"SPF result: {spf[:100]}", "CRITICAL", 30))
    elif not spf:
        findings.append(finding("No SPF record found",
                                "Email lacks SPF authentication header", "MEDIUM", 10))
    if not dkim:
        findings.append(finding("No DKIM signature", "Email is not DKIM signed", "MEDIUM", 10))
    if "dmarc=fail" in dmarc.lower():
        findings.append(finding("DMARC authentication failed",
                                "DMARC check failed — sender may be spoofed", "CRITICAL", 30))

    trusted = find_lookalike(from_domain)
    if trusted:
        findings.append(finding(f"Possible domain spoofing of {trusted}",
                                f"Sender domain '{from_domain}' resembles '{trusted}'",
                                "CRITICAL", 35))
    if hops > 6:
        findings.append(finding("Excessive mail routing hops",
                                f"{hops} Received headers — may indicate obfuscation", "LOW", 5))

    return findings, {
        "from": sender,
        "reply_to": reply_to,
        "return_path": return_path,
        "spf": spf or "Not present",
        "dkim": "Present" if dkim else "Not present",
        "dmarc": dmarc[:100] or "Not present",
        "received_hops": hops,
    }


def analyze_content(plain, html):
    findings = []
    body = f"{plain} {html}".lower()

    urgency = [k for k in URGENCY_KEYWORDS if k in body]
    if len(urgency) >= 3:
        findings.append(finding("High urgency language detected",
                                f"Keywords: {', '.join(urgency[:5])}", "HIGH", 20))
    elif urgency:
        findings.append(finding("Urgency language detected",
                                f"Keywords: {', '.join(urgency)}", "MEDIUM", 10))

    phrases = [k for k in SUSPICIOUS_KEYWORDS if k in body]
    if len(phrases) >= 3:
        findings.append(finding("Multiple suspicious phrases detected",
                                f"Phrases: {', '.join(phrases[:5])}", "HIGH", 20))
    elif phrases:
        findings.append(finding("Suspicious phrases detected",
                                f"Phrases: {', '.join(phrases)}", "MEDIUM", 10))

    if re.search(r"\bdear\s+(customer|user|account holder|valued|member)\b", body):
        findings.append(finding("Generic greeting used",
                                "Email uses impersonal greeting — legitimate orgs use your name",
                                "LOW", 5))
    if re.search(r"(enter|provide|confirm|verify).{0,30}"
                 r"(password|credential|ssn|social security|credit card|card number)", body):
        findings.append(finding("Credential/sensitive data request",
                                "Email requests passwords, credentials, or sensitive information",
                                "CRITICAL", 35))
    return findings


def analyze_urls(plain, html):
    findings = []
    urls = extract_urls(f"{plain} {html}")
    domains = set()

    for url in urls:
        domain = get_url_domain(url)
        if not domain:
            continue
        domains.add(domain)

        if is_ip_address(domain):
            findings.append(finding("URL uses IP address instead of domain",
                                    f"URL: {url[:80]}", "HIGH", 25))
        if is_shortener(domain):
            findings.append(finding("URL shortener detected",
                                    f"Shortened URL hides true destination: {url[:80]}",
                                    "MEDIUM", 15))
        tld = next((t for t in SUSPICIOUS_TLDS if domain.endswith(t)), None)
        if tld:
            findings.append(finding(f"Suspicious TLD detected ({tld})",
                                    f"Domain: {domain}", "MEDIUM", 15))
        trusted = find_lookalike(domain)
        if trusted:
            findings.append(finding(f"Possible typosquatting of {trusted}",
                                    f"Suspicious domain: {domain}", "CRITICAL", 35))
        if len(re.findall(r"%[0-9a-fA-F]{2}", url)) > 3:
            findings.append(finding("Heavily encoded/obfuscated URL",
                                    f"URL contains excessive encoding: {url[:80]}", "HIGH", 20))

    if len(domains) > 5:
        findings.append(finding("High number of unique domains in email",
                                f"{len(domains)} different domains found — may indicate spray attack",
                                "LOW", 5))
    return findings, urls[:10]


def analyze_attachments(attachments):
    findings = []
    for att in attachments:
        name = att["filename"]
        lower = name.lower()
        ext = "." + lower.rsplit(".", 1)[-1] if "." in lower else ""

        if ext in DANGEROUS_EXTENSIONS:
            findings.append(finding(f"Dangerous attachment type: {ext}",
                                    f"File: {name} — can execute malicious code", "CRITICAL", 40))
            if lower.count(".") > 1:  # e.g. invoice.pdf.exe
                findings.append(finding("Double extension detected",
                                        f"File '{name}' uses double extension to disguise type",
                                        "CRITICAL", 40))
        elif ext in SUSPICIOUS_EXTENSIONS:
            findings.append(finding(f"Suspicious attachment type: {ext}",
                                    f"File: {name} — may contain macros or malware", "HIGH", 20))
    return findings


# ─── Scoring and report ──────────────────────────────────────────────────────

def calculate_risk(score):
    if score >= 70:
        return "CRITICAL", "🔴 HIGH PROBABILITY PHISHING"
    if score >= 45:
        return "HIGH", "🟠 LIKELY PHISHING"
    if score >= 20:
        return "MEDIUM", "🟡 SUSPICIOUS"
    return "LOW", "🟢 LIKELY LEGITIMATE"


def analyze_email(raw):
    """Analyze the raw bytes of an .eml file and return a JSON-ready report."""
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    if not msg.keys():
        raise NotAnEmailError("No email headers found.")

    plain, html = get_body(msg)
    attachments = get_attachments(msg)
    header_findings, header_info = analyze_headers(msg)
    url_findings, urls = analyze_urls(plain, html)

    indicators = (header_findings + analyze_content(plain, html)
                  + url_findings + analyze_attachments(attachments))
    indicators.sort(key=lambda f: SEVERITIES.index(f["severity"]))
    score = min(100, sum(f["score"] for f in indicators))
    level, verdict = calculate_risk(score)

    summary = {"total_indicators": len(indicators)}
    for severity in SEVERITIES:
        summary[severity.lower()] = sum(f["severity"] == severity for f in indicators)

    return {
        "generated": datetime.now().isoformat(timespec="seconds"),
        "verdict": verdict,
        "risk_level": level,
        "risk_score": score,
        "email_headers": header_info,
        "indicators": indicators,
        "urls_found": urls,
        "attachments": attachments,
        "summary": summary,
    }
