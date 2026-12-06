import re
from typing import Tuple, Dict

def redact_uae_pii(text: str) -> Tuple[str, Dict[str, int]]:
    """
    Zero-retention local PII sanitizer compliant with UAE PDPL.
    Strips Emirates IDs, Passport numbers, and UAE phone numbers before LLM reasoning.
    """
    counts = {"emirates_ids": 0, "passports": 0, "uae_phones": 0}

    # Emirates ID format: 784-YYYY-NNNNNNN-C
    eid_pattern = r"\b784[-\s]?\d{4}[-\s]?\d{7}[-\s]?\d\b"
    text, counts["emirates_ids"] = re.subn(eid_pattern, "[REDACTED_EMIRATES_ID]", text)

    # UAE Mobile format: +971 5X XXX XXXX or 05X XXX XXXX
    phone_pattern = r"(?:\+971|00971|0)?[-\s]?5[024568][-\s]?\d{3}[-\s]?\d{4}\b"
    text, counts["uae_phones"] = re.subn(phone_pattern, "[REDACTED_UAE_PHONE]", text)

    # Passport heuristic near 'Passport' keyword
    passport_pattern = r"(?i)(passport\s*(?:no|number|#)?[:\s]*)([A-Z0-9]{7,9})\b"
    text, counts["passports"] = re.subn(passport_pattern, r"\1[REDACTED_PASSPORT]", text)

    return text, counts
