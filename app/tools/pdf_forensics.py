import re
from pathlib import Path
from typing import Dict, Any, List
import fitz  # PyMuPDF
import pikepdf

SUSPICIOUS_PRODUCERS = [
    "ilovepdf", "smallpdf", "sejda", "pdf24", "foxit", "nitro",
    "adobe acrobat", "preview", "canva", "libreoffice", "wps"
]

def inspect_pdf_forensics(file_path: str) -> Dict[str, Any]:
    """
    Performs byte-level and structural forensic checks on a Dubai real estate PDF
    (Escrow Invoice, Form F, Oqood, or Title Deed) to detect post-issuance tampering.
    """
    path = Path(file_path)
    if not path.exists():
        return {"error": f"File not found: {file_path}"}

    raw_bytes = path.read_bytes()
    flags: List[str] = []
    risk_score = 0

    # 1. Check for incremental updates (multiple %%EOF markers)
    eof_count = len(re.findall(rb"%%EOF", raw_bytes))
    if eof_count > 1:
        flags.append(f"INCREMENTAL_SAVE_DETECTED: Found {eof_count} %%EOF markers (indicates post-creation edit).")
        risk_score += 35

    # 2. Inspect Metadata (CreationDate vs ModDate & Producer/Creator tools)
    with pikepdf.open(file_path) as pdf:
        meta = dict(pdf.docinfo)
        creator = str(meta.get("/Creator", "")).lower()
        producer = str(meta.get("/Producer", "")).lower()
        creation_date = str(meta.get("/CreationDate", ""))
        mod_date = str(meta.get("/ModDate", ""))

        if creation_date and mod_date and creation_date != mod_date:
            flags.append(f"TIMESTAMP_DRIFT: CreationDate ({creation_date}) != ModDate ({mod_date}).")
            risk_score += 25

        for tool in SUSPICIOUS_PRODUCERS:
            if tool in creator or tool in producer:
                flags.append(f"CONSUMER_EDITOR_DETECTED: Document touched by '{tool}' (Creator: {creator}, Producer: {producer}).")
                risk_score += 30
                break

    # 3. Extract UAE IBANs & check font consistency across text spans
    doc = fitz.open(file_path)
    extracted_ibans: List[str] = []
    iban_fonts = set()

    for page_num, page in enumerate(doc, start=1):
        blocks = page.get_text("dict")["blocks"]
        for block in blocks:
            for line in block.get("lines", []):
                for span in line.get("spans", []):
                    text = span.get("text", "").strip()
                    # Match UAE IBAN pattern (AE + 21 digits, allowing spaces)
                    matches = re.findall(r"\bAE\d{2}(?:\s?\d){19}\b", text.replace(" ", ""))
                    if not matches:
                        # Also check spaced format inside raw span
                        spaced = re.findall(r"AE\d{2}[\s\d]{19,25}", text)
                        for s in spaced:
                            clean = re.sub(r"\s+", "", s)
                            if len(clean) == 23:
                                matches.append(clean)
                    for m in matches:
                        extracted_ibans.append(m)
                        iban_fonts.add((page_num, span.get("font"), round(span.get("size", 0), 1)))

    if len(iban_fonts) > 1:
        flags.append(f"FONT_MISMATCH_ON_IBAN: Multiple fonts/sizes detected on IBAN fields: {list(iban_fonts)}.")
        risk_score += 30

    doc.close()

    return {
        "file": path.name,
        "eof_revisions": eof_count,
        "extracted_ibans": list(set(extracted_ibans)),
        "iban_font_signatures": [str(f) for f in iban_fonts],
        "forensic_flags": flags,
        "forensic_risk_score": min(risk_score, 100),
        "verdict": "HIGH_RISK_TAMPERING" if risk_score >= 50 else ("SUSPICIOUS" if risk_score >= 25 else "CLEAN_STRUCTURE")
    }
