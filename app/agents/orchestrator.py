import os
import json
from typing import TypedDict, Dict, Any, List
from dotenv import load_dotenv
from langgraph.graph import StateGraph, END
from app.privacy.pii_redactor import redact_uae_pii
from app.tools.pdf_forensics import inspect_pdf_forensics
from app.tools.rera_iban import audit_rera_escrow_iban
from app.tools.comm_forensics import inspect_communication_forensics
from app.actions.escrow_hold import execute_autonomous_escrow_decision

load_dotenv()

class DealAuditState(TypedDict):
    deal_id: str
    sender_email: str
    raw_message: str
    sanitized_message: str
    pii_redacted_counts: Dict[str, int]
    pdf_path: str
    deal_type: str
    investigation_plan: List[str]
    pdf_report: Dict[str, Any]
    iban_reports: List[Dict[str, Any]]
    comm_report: Dict[str, Any]
    composite_risk_score: int
    reasoning_trace: List[str]
    executive_dossier: str
    final_action: Dict[str, Any]

def privacy_gateway_node(state: DealAuditState) -> DealAuditState:
    clean_msg, counts = redact_uae_pii(state["raw_message"])
    trace = state.get("reasoning_trace", [])
    trace.append(f"[1. Privacy Gateway] Sanitized PII locally under UAE PDPL: {counts}")
    return {**state, "sanitized_message": clean_msg, "pii_redacted_counts": counts, "reasoning_trace": trace}

def planner_node(state: DealAuditState) -> DealAuditState:
    trace = state["reasoning_trace"]
    plan = [
        "DISPATCH_PDF_BYTE_FORENSICS (Check %%EOF trailers, font subsets & metadata tampering)",
        f"DISPATCH_RERA_IBAN_AUDITOR (Validate MOD-97 checksum & {state.get('deal_type', 'OFF_PLAN_ESCROW')} trust rules)",
        "DISPATCH_COMM_SPOOF_HUNTER (Audit sender domain typosquatting & BEC coercion)"
    ]
    trace.append(f"[2. Supervisor Planner] Formulated 3-step autonomous verification plan for {state['deal_id']}")
    return {**state, "investigation_plan": plan, "reasoning_trace": trace}

def forensic_investigation_node(state: DealAuditState) -> DealAuditState:
    trace = state["reasoning_trace"]
    pdf_res = inspect_pdf_forensics(state["pdf_path"])
    trace.append(f"[3a. PDF Forensics Agent] Verdict={pdf_res.get('verdict')} | Flags={len(pdf_res.get('forensic_flags', []))}")

    iban_results = []
    ibans = pdf_res.get("extracted_ibans", [])
    if len(ibans) > 1:
        trace.append(f"[3b. Anomaly Escalation] Multiple distinct IBANs ({len(ibans)}) found in single PDF — white-out attack suspected.")
    for iban in ibans:
        res = audit_rera_escrow_iban(iban, deal_type=state.get("deal_type", "OFF_PLAN_ESCROW"))
        iban_results.append(res)
        trace.append(f"[3b. RERA/IBAN Agent] {iban} -> {res['verdict']} ({res['bank_name']})")

    comm_res = inspect_communication_forensics(state["sender_email"], state["sanitized_message"])
    trace.append(f"[3c. Comm Spoof Agent] Domain={comm_res.get('sender_domain')} | Verdict={comm_res.get('verdict')}")

    return {
        **state,
        "pdf_report": pdf_res,
        "iban_reports": iban_results,
        "comm_report": comm_res,
        "reasoning_trace": trace
    }

def generate_executive_dossier(deal_id: str, score: int, decision: str, findings: Dict[str, Any]) -> str:
    """Uses Groq Llama-3.3-70B if API key is configured; falls back gracefully offline."""
    api_key = os.getenv("GROQ_API_KEY")
    if api_key:
        try:
            from groq import Groq
            client = Groq(api_key=api_key)
            prompt = (
                f"You are AmanaGuard AI, an autonomous Dubai real estate escrow security investigator. "
                f"Write a concise 4-sentence executive incident & compliance dossier for Deal {deal_id} "
                f"(Decision: {decision}, Risk Score: {score}/100) based strictly on these forensic findings: "
                f"{json.dumps(findings)}. Mention Dubai RERA escrow compliance and immediate recommended action."
            )
            resp = client.chat.completions.create(
                model="llama-3.3-70b-versatile",
                messages=[{"role": "user", "content": prompt}],
                temperature=0.1,
                max_tokens=220
            )
            return resp.choices[0].message.content.strip()
        except Exception:
            pass

    if decision == "ESCROW_TRANSFER_FROZEN":
        return (
            f"INCIDENT ALERT ({deal_id}): AmanaGuard AI detected critical pre-transfer fraud indicators "
            f"(Composite Risk: {score}/100) and automatically froze escrow settlement. Forensic telemetry "
            f"identified structural PDF anomalies, unverified beneficiary IBAN routing outside approved RERA Trust Accounts, "
            f"and/or sender domain impersonation. Conveyancer must verify payment instructions out-of-band via RERA-registered contact."
        )
    return (
        f"COMPLIANCE CLEARANCE ({deal_id}): AmanaGuard AI verified structural PDF integrity, confirmed an active "
        f"RERA-registered UAE escrow IBAN, and validated sender domain authenticity (Risk Score: {score}/100). "
        f"Transaction is cleared for standard settlement under UAE PDPL zero-retention governance."
    )

def autonomous_decision_node(state: DealAuditState) -> DealAuditState:
    trace = state["reasoning_trace"]
    pdf_score = state["pdf_report"].get("forensic_risk_score", 0)
    comm_score = state["comm_report"].get("comm_risk_score", 0)
    max_iban_score = max([r.get("compliance_risk_score", 0) for r in state["iban_reports"]], default=50)

    multi_iban_bonus = 40 if len(state["pdf_report"].get("extracted_ibans", [])) > 1 else 0
    composite = min(100, max(pdf_score, comm_score, max_iban_score) + multi_iban_bonus)

    findings = {
        "pdf_flags": state["pdf_report"].get("forensic_flags", []),
        "iban_audits": state["iban_reports"],
        "comm_flags": state["comm_report"].get("comm_flags", [])
    }
    action = execute_autonomous_escrow_decision(state["deal_id"], composite, findings)
    dossier = generate_executive_dossier(state["deal_id"], composite, action["decision"], findings)
    trace.append(f"[4. Autonomous Execution] Score={composite}/100 -> Decision={action['decision']}")
    return {
        **state,
        "composite_risk_score": composite,
        "executive_dossier": dossier,
        "final_action": action,
        "reasoning_trace": trace
    }

def build_amanaguard_graph():
    workflow = StateGraph(DealAuditState)
    workflow.add_node("privacy_gateway", privacy_gateway_node)
    workflow.add_node("planner", planner_node)
    workflow.add_node("forensic_investigation", forensic_investigation_node)
    workflow.add_node("autonomous_decision", autonomous_decision_node)

    workflow.set_entry_point("privacy_gateway")
    workflow.add_edge("privacy_gateway", "planner")
    workflow.add_edge("planner", "forensic_investigation")
    workflow.add_edge("forensic_investigation", "autonomous_decision")
    workflow.add_edge("autonomous_decision", END)
    return workflow.compile()
