import re
from typing import Dict, Any, List

# Major UAE Bank Codes (3-digit identifier after AE + 2 check digits)
UAE_BANK_CODES = {
    "026": "Emirates NBD",
    "033": "Mashreq Bank",
    "044": "Standard Chartered UAE",
    "035": "First Abu Dhabi Bank (FAB)",
    "003": "Abu Dhabi Commercial Bank (ADCB)",
    "021": "Dubai Islamic Bank (DIB)",
    "034": "Emirates Islamic Bank",
    "046": "Commercial Bank of Dubai (CBD)",
    "040": "RAKBANK",
    "050": "Abu Dhabi Islamic Bank (ADIB)",
}

# Simulated Verified RERA Escrow Registry (For prototype/demo; expandable via pilot brokerage whitelist)
VERIFIED_RERA_ESCROW_ACCOUNTS = {
    "AE070331234567890123456": {
        "developer": "Emaar Development PJSC",
        "project": "Dubai Creek Harbour - Tower 4",
        "rera_escrow_no": "RERA-ESC-88412",
        "bank": "Mashreq Bank",
        "status": "ACTIVE_TRUST_ACCOUNT"
    },
    "AE190260001019876543210": {
        "developer": "DAMAC Properties Dubai Co. LLC",
        "project": "DAMAC Lagoons - Malta",
        "rera_escrow_no": "RERA-ESC-91204",
        "bank": "Emirates NBD",
        "status": "ACTIVE_TRUST_ACCOUNT"
    }
}

def validate_uae_iban_checksum(iban: str) -> bool:
    """Validates a 23-character UAE IBAN using international ISO 13616 MOD-97 math."""
    clean = re.sub(r"\s+", "", iban).upper()
    if not re.match(r"^AE\d{21}$", clean):
        return False
    # Move first 4 chars (AE + check digits) to end, convert A=10..Z=35
    rearranged = clean[4:] + clean[:4]
    numeric_str = "".join(str(int(ch, 36)) if ch.isalpha() else ch for ch in rearranged)
    return int(numeric_str) % 97 == 1

def audit_rera_escrow_iban(iban: str, deal_type: str = "OFF_PLAN_ESCROW") -> Dict[str, Any]:
    """
    Audits a UAE IBAN against checksum validity, UAE bank routing codes,
    and RERA Escrow Trust Account compliance rules.
    """
    clean = re.sub(r"\s+", "", iban).upper()
    flags: List[str] = []
    risk_score = 0

    if not validate_uae_iban_checksum(clean):
        flags.append(f"INVALID_IBAN_CHECKSUM: '{clean}' fails UAE 23-char ISO-13616 MOD-97 verification.")
        return {
            "iban": clean,
            "valid_checksum": False,
            "bank_name": "UNKNOWN",
            "rera_verified": False,
            "compliance_flags": flags,
            "compliance_risk_score": 100,
            "verdict": "CRITICAL_BLOCK"
        }

    bank_code = clean[4:7]
    bank_name = UAE_BANK_CODES.get(bank_code, f"Unrecognized/Foreign Routing Code ({bank_code})")
    if bank_code not in UAE_BANK_CODES:
        flags.append(f"UNRECOGNIZED_UAE_BANK_CODE: Routing prefix '{bank_code}' is not a major UAE escrow bank.")
        risk_score += 45

    escrow_record = VERIFIED_RERA_ESCROW_ACCOUNTS.get(clean)
    if deal_type == "OFF_PLAN_ESCROW" and not escrow_record:
        flags.append(
            "UNREGISTERED_ESCROW_IBAN: Off-plan payment IBAN is NOT linked to an approved RERA Project Trust Account. "
            "Possible BEC IBAN-swap or unauthorized corporate/personal account."
        )
        risk_score += 65

    return {
        "iban": clean,
        "valid_checksum": True,
        "bank_name": bank_name,
        "rera_verified": bool(escrow_record),
        "escrow_details": escrow_record or "NOT_FOUND_IN_RERA_TRUST_REGISTRY",
        "compliance_flags": flags,
        "compliance_risk_score": min(risk_score, 100),
        "verdict": "CRITICAL_BLOCK" if risk_score >= 60 else ("WARNING" if risk_score > 0 else "VERIFIED_RERA_ESCROW")
    }
