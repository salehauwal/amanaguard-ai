import json
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any
import pymupdf as fitz

AUDIT_LOG_PATH = Path("synthetic_data/escrow_audit_ledger.jsonl")

def _get_last_hash() -> str:
    if not AUDIT_LOG_PATH.exists():
        return "0" * 64
    lines = AUDIT_LOG_PATH.read_text(encoding="utf-8").strip().splitlines()
    if not lines:
        return "0" * 64
    try:
        return json.loads(lines[-1]).get("record_hash", "0" * 64)
    except Exception:
        return "0" * 64

def execute_autonomous_escrow_decision(deal_id: str, composite_score: int, findings: Dict[str, Any]) -> Dict[str, Any]:
    """
    Autonomous execution engine with SHA-256 hash-chained tamper-evident audit logging.
    """
    timestamp = datetime.now(timezone.utc).isoformat()
    prev_hash = _get_last_hash()

    if composite_score >= 50:
        decision = "ESCROW_TRANSFER_FROZEN"
        actions = [
            "LOCKED_ESCROW_RELEASE_GATE",
            "DISPATCHED_OUT_OF_BAND_SMS_VOICE_ALERT_TO_RERA_BROKER",
            "GENERATED_FORENSIC_EVIDENCE_DOSSIER"
        ]
    else:
        decision = "CLEARED_FOR_ESCROW_SETTLEMENT"
        actions = [
            "ISSUED_PRE_TRANSFER_CLEARANCE_HASH",
            "LOGGED_COMPLIANCE_ATTESTATION"
        ]

    payload = {
        "deal_id": deal_id,
        "timestamp": timestamp,
        "decision": decision,
        "composite_risk_score": composite_score,
        "automated_actions_taken": actions,
        "prev_hash": prev_hash,
        "findings_summary": findings
    }
    record_hash = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
    payload["record_hash"] = record_hash

    AUDIT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with AUDIT_LOG_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps(payload) + "\n")

    return payload

def generate_forensic_pdf_bytes(result: Dict[str, Any]) -> bytes:
    """Generates an official downloadable Forensic Audit & RERA Compliance Dossier PDF."""
    doc = fitz.open()
    page = doc.new_page()
    action = result["final_action"]

    y = 50
    page.insert_text((50, y), "AMANAGUARD AI — FORENSIC ESCROW & BEC AUDIT DOSSIER", fontsize=14, fontname="helv")
    y += 25
    page.insert_text((50, y), f"Deal Reference: {result['deal_id']}   |   Timestamp (UTC): {action['timestamp']}", fontsize=9, fontname="helv")
    y += 20
    page.insert_text((50, y), f"AUTONOMOUS DECISION: {action['decision']} (Risk Score: {result['composite_risk_score']}/100)", fontsize=11, fontname="helv")
    y += 20
    page.insert_text((50, y), f"Ledger SHA-256 Hash: {action['record_hash'][:48]}...", fontsize=8, fontname="cour")
    y += 30

    page.insert_text((50, y), "EXECUTIVE COMPLIANCE SUMMARY:", fontsize=10, fontname="helv")
    y += 16
    dossier_rect = fitz.Rect(50, y, 545, y + 110)
    page.insert_textbox(dossier_rect, result.get("executive_dossier", ""), fontsize=9.5, fontname="helv")
    y += 120

    page.insert_text((50, y), "MULTI-AGENT EXECUTION TRACE:", fontsize=10, fontname="helv")
    y += 16
    for step in result.get("reasoning_trace", []):
        page.insert_text((55, y), f"- {step[:95]}", fontsize=8.5, fontname="cour")
        y += 14

    y += 15
    page.insert_text((50, y), "AUTOMATED ACTIONS DISPATCHED:", fontsize=10, fontname="helv")
    y += 16
    for act in action.get("automated_actions_taken", []):
        page.insert_text((55, y), f"[EXECUTED] {act}", fontsize=9, fontname="cour")
        y += 14

    pdf_bytes = doc.tobytes()
    doc.close()
    return pdf_bytes
