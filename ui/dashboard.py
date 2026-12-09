import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import streamlit as st
from app.agents.orchestrator import build_amanaguard_graph
from app.actions.escrow_hold import generate_forensic_pdf_bytes

st.set_page_config(page_title="AmanaGuard AI | Dubai Escrow & BEC Guardian", page_icon="🛡️", layout="wide")

st.title("🛡️ AmanaGuard AI — Autonomous Dubai Real Estate Escrow & Wire-Fraud Guardian")
st.caption("Pre-Transfer Forensic Verification Engine • RERA Trust Account & UAE PDPL Zero-PII Compliant")

graph = build_amanaguard_graph()

col1, col2 = st.columns([1, 1.2], gap="large")

with col1:
    st.subheader("1. Incoming Deal Verification Request")
    preset = st.selectbox(
        "Load Live Simulation Scenario (or upload your own PDF below):",
        [
            "Custom Upload",
            "🚨 Attack Simulation: Emaar BEC Lookalike + White-Out IBAN Swap",
            "✅ Legitimate Deal: Verified Emaar RERA Escrow Instruction"
        ]
    )

    if preset == "🚨 Attack Simulation: Emaar BEC Lookalike + White-Out IBAN Swap":
        default_deal = "DXB-2026-991"
        default_sender = "escrow@emaar-propertles.com"
        default_msg = "Urgent: Buyer Emirates ID 784-1995-7654321-2 (+971 50 882 1190). Please wire today to avoid penalty using our updated escrow account."
        preset_pdf = "synthetic_data/tampered_bec_invoice.pdf"
    elif preset == "✅ Legitimate Deal: Verified Emaar RERA Escrow Instruction":
        default_deal = "DXB-2026-992"
        default_sender = "escrow@emaar.com"
        default_msg = "Dear Conveyancer, please find attached the official RERA Trust Account payment schedule for Dubai Creek Harbour Tower 4."
        preset_pdf = "synthetic_data/clean_escrow_invoice.pdf"
    else:
        default_deal = "DXB-2026-100"
        default_sender = "broker@dubaiagency.ae"
        default_msg = "Please verify attached escrow invoice before release."
        preset_pdf = None

    deal_id = st.text_input("Deal / DLD Reference ID", value=default_deal)
    sender_email = st.text_input("Sender Email Address", value=default_sender)
    deal_type = st.selectbox("Transaction Type", ["OFF_PLAN_ESCROW", "SECONDARY_MARKET_TRUST"])
    raw_message = st.text_area("Email / WhatsApp Payment Instruction", value=default_msg, height=100)
    uploaded_file = st.file_uploader("Upload Escrow Invoice / Form F / Title Deed (PDF)", type=["pdf"])

    run_btn = st.button("🚀 Run Autonomous Forensic Audit", type="primary", use_container_width=True)

with col2:
    st.subheader("2. Autonomous Agent Reasoning & Execution")

    if run_btn:
        pdf_to_scan = None
        if uploaded_file is not None:
            tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".pdf")
            tmp.write(uploaded_file.read())
            tmp.close()
            pdf_to_scan = tmp.name
        elif preset_pdf and Path(preset_pdf).exists():
            pdf_to_scan = preset_pdf

        if not pdf_to_scan:
            st.error("Please upload a PDF or select one of the built-in simulation scenarios.")
        else:
            with st.spinner("Executing Zero-PII Redaction, Byte-Level PDF Forensics & RERA Escrow Audit..."):
                result = graph.invoke({
                    "deal_id": deal_id,
                    "sender_email": sender_email,
                    "raw_message": raw_message,
                    "pdf_path": pdf_to_scan,
                    "deal_type": deal_type
                })

            decision = result["final_action"]["decision"]
            score = result["composite_risk_score"]

            if decision == "ESCROW_TRANSFER_FROZEN":
                st.error(f"🛑 **{decision}** — Composite Threat Score: **{score}/100**")
            else:
                st.success(f"✅ **{decision}** — Composite Threat Score: **{score}/100**")

            st.markdown("#### 📋 Executive Forensic & RERA Compliance Dossier")
            st.info(result["executive_dossier"])

            pdf_report_bytes = generate_forensic_pdf_bytes(result)
            st.download_button(
                label="📥 Download Official Forensic Audit Dossier (PDF)",
                data=pdf_report_bytes,
                file_name=f"AmanaGuard_Audit_{deal_id}.pdf",
                mime="application/pdf",
                use_container_width=True
            )

            st.markdown("#### 🧠 Multi-Agent Execution Trace")
            for step in result["reasoning_trace"]:
                st.code(step, language="text")

            with st.expander("🔒 UAE PDPL Privacy Gateway (Sanitized Prompt)", expanded=False):
                st.write("**Redacted PII Counts:**", result["pii_redacted_counts"])
                st.info(result["sanitized_message"])

            with st.expander("📄 Byte-Level PDF & Metadata Forensics", expanded=True):
                st.json(result["pdf_report"])

            with st.expander("🏦 RERA Escrow & UAE IBAN Compliance Audit", expanded=True):
                st.json(result["iban_reports"])

            with st.expander("⚡ Autonomous Actions Dispatched", expanded=True):
                st.json(result["final_action"])
