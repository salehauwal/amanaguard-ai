from difflib import SequenceMatcher
from typing import Dict, Any, List

TRUSTED_DUBAI_DOMAINS = [
    "emaar.com", "damacgroup.com", "nakheel.com", "aldar.com",
    "dubailand.gov.ae", "dld.gov.ae", "meraas.com", "sobha.com"
]

BEC_URGENCY_PHRASES = [
    "updated escrow account", "new beneficiary iban", "wire today to avoid penalty",
    "urgent bank change", "ignore previous invoice", "do not call", "confidential transfer"
]

def inspect_communication_forensics(sender_email: str, message_body: str) -> Dict[str, Any]:
    """
    Analyzes sender domain for typosquatting/spoofing against trusted Dubai developers/authorities
    and scans message text for Business Email Compromise (BEC) linguistic coercion.
    """
    flags: List[str] = []
    risk_score = 0

    domain = sender_email.split("@")[-1].lower().strip() if "@" in sender_email else ""
    if not domain:
        return {"error": "Invalid sender email format", "comm_risk_score": 100}

    # 1. Typosquatting / Lookalike Domain Detection
    for trusted in TRUSTED_DUBAI_DOMAINS:
        if domain != trusted:
            similarity = SequenceMatcher(None, domain, trusted).ratio()
            brand_root = trusted.split(".")[0]
            if similarity >= 0.80:
                flags.append(
                    f"LOOKALIKE_DOMAIN_SPOOFING: '{domain}' mimics trusted Dubai entity '{trusted}' "
                    f"(Similarity: {round(similarity * 100, 1)}%)."
                )
                risk_score += 65
                break
            if brand_root in domain:
                flags.append(
                    f"BRAND_IMPERSONATION_DOMAIN: '{domain}' contains protected Dubai brand '{brand_root}' "
                    f"outside official domain '{trusted}'."
                )
                risk_score += 65
                break

    # 2. Free webmail check for high-value escrow instructions
    if domain in {"gmail.com", "yahoo.com", "hotmail.com", "outlook.com"}:
        flags.append(f"UNVERIFIED_FREE_WEBMAIL: Official escrow/developer instruction sent from '{domain}'.")
        risk_score += 40

    # 3. BEC Social Engineering / Urgency Coercion Detection
    lower_body = message_body.lower()
    matched_triggers = [p for p in BEC_URGENCY_PHRASES if p in lower_body]
    if matched_triggers:
        flags.append(f"BEC_COERCION_LANGUAGE: Detected high-risk wire-diversion phrases: {matched_triggers}.")
        risk_score += min(35, len(matched_triggers) * 20)

    return {
        "sender_domain": domain,
        "comm_flags": flags,
        "comm_risk_score": min(risk_score, 100),
        "verdict": "SPOOF_DETECTED" if risk_score >= 50 else ("SUSPICIOUS" if risk_score > 0 else "TRUSTED_SENDER")
    }
