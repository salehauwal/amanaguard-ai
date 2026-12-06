import shutil
import pymupdf as fitz
import pikepdf

# 1. Generate CLEAN Dubai Escrow Invoice
clean_doc = fitz.open()
page = clean_doc.new_page()
page.insert_text((50, 80), "DUBAI REAL ESTATE ESCROW PAYMENT INSTRUCTION", fontsize=16, fontname="helv")
page.insert_text((50, 120), "Project: Dubai Creek Harbour - Tower 4 (Emaar Development PJSC)", fontsize=11, fontname="helv")
page.insert_text((50, 145), "RERA Escrow Registration: RERA-ESC-88412", fontsize=11, fontname="helv")
page.insert_text((50, 170), "Beneficiary IBAN: AE070331234567890123456", fontsize=12, fontname="helv")
page.insert_text((50, 195), "Amount Due: AED 1,250,000.00", fontsize=12, fontname="helv")
clean_doc.save("synthetic_data/clean_escrow_invoice.pdf")
clean_doc.close()

shutil.copy("synthetic_data/clean_escrow_invoice.pdf", "synthetic_data/tampered_bec_invoice.pdf")

tampered_doc = fitz.open("synthetic_data/tampered_bec_invoice.pdf")
p = tampered_doc[0]
rect = fitz.Rect(45, 155, 450, 180)
p.draw_rect(rect, color=(1, 1, 1), fill=(1, 1, 1))
p.insert_text((50, 170), "Beneficiary IBAN: AE460260000009998887776", fontsize=11, fontname="cour")
tampered_doc.saveIncr()
tampered_doc.close()

# Inject suspicious editor metadata
with pikepdf.open("synthetic_data/tampered_bec_invoice.pdf", allow_overwriting_input=True) as pdf:
    pdf.docinfo["/Producer"] = "iLovePDF Editor 2.4"
    pdf.docinfo["/ModDate"] = "D:20261205221500+04'00'"
    pdf.save("synthetic_data/tampered_bec_invoice.pdf")

print("GENERATED: clean_escrow_invoice.pdf & tampered_bec_invoice.pdf")
