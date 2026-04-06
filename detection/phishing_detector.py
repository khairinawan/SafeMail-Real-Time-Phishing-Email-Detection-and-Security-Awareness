"""Phishing detection module for SafeMail."""
import re
from typing import Tuple, List

# Suspicious keywords commonly used in phishing emails
PHISHING_KEYWORDS = [
    "verify your account", "urgent", "click here", "login immediately",
    "account suspended", "confirm password", "free voucher", "reset your password",
    "verify account", "confirm now", "act now", "limited time", "winner",
    "congratulations", "claim your prize", "suspended account", "verify identity",
    "update your information", "unusual activity", "verify payment"
]

SUSPICIOUS_URL_PATTERN = re.compile(
    r'https?://(?:[a-zA-Z0-9-]+\.)*(?:bit\.ly|tinyurl|t\.co|goo\.gl|shorte\.st|adf\.ly)[^\s\)\"\']*',
    re.IGNORECASE
)


def detect_phishing(
    email_content: str,
    sender: str = "",
    keywords: List[str] = None
) -> Tuple[bool, List[str], str]:
    """
    Analyze email content for phishing indicators.
    Returns (is_phishing: bool, reasons: List[str], risk_level: str)
    risk_level: HIGH, MEDIUM, LOW, or SAFE
    """
    reasons = []
    content_lower = email_content.lower().strip()
    keywords = keywords or PHISHING_KEYWORDS

    # 1. Suspicious keywords
    for keyword in keywords:
        if keyword in content_lower:
            reasons.append(f"Suspicious keyword detected: '{keyword}'")

    # 2. URL shorteners (Malicious link)
    url_matches = SUSPICIOUS_URL_PATTERN.findall(email_content)
    if url_matches:
        reasons.append(f"Malicious link detected: {len(url_matches)} shortened URL(s)")

    # 3. Generic link text
    if re.search(r'click\s+(here|now|this\s+link)', content_lower) and 'http' not in content_lower:
        reasons.append("'Click here' style text without visible destination URL")

    # 4. Sender impersonation
    if sender:
        sender_lower = sender.lower()
        if any(legit in sender_lower for legit in ["shopee", "shope"]):
            if not any(d in sender_lower for d in [".com", ".my", ".sg", ".co"]):
                reasons.append("Suspicious sender address (possible spoofed domain)")

    # 5. Urgency indicators
    urgency_patterns = ["immediately", "within 24 hours", "act now", "expires today"]
    urgency_count = sum(1 for p in urgency_patterns if p in content_lower)
    if urgency_count >= 2:
        reasons.append("Urgent language used - common phishing tactic")

    # Risk level
    if len(reasons) == 0:
        return (False, [], "SAFE")
    if any("Malicious link" in r for r in reasons) or len(reasons) >= 3:
        risk_level = "HIGH"
    elif len(reasons) >= 2:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"
    return (True, reasons, risk_level)
