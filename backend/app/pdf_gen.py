import io
import qrcode
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas


def format_inr(amount_paise: int) -> str:
    rupees = amount_paise // 100
    paise = amount_paise % 100
    s = str(rupees)
    if len(s) > 3:
        last3 = s[-3:]
        rest = s[:-3]
        groups = []
        while len(rest) > 2:
            groups.insert(0, rest[-2:])
            rest = rest[:-2]
        if rest:
            groups.insert(0, rest)
        formatted_int = ",".join(groups) + "," + last3
    else:
        formatted_int = s
    return f"INR {formatted_int}.{paise:02d}"


def build_receipt_pdf(
    charity_name: str,
    charity_number: str,
    registration_80g: str,
    charity_address: str,
    receipt_number: str,
    donor_name: str,
    amount_paise: int,
    donation_date: str,
    financial_year: str,
    section: str,
    key_fingerprint: str,
    compact_qr: str,
    payload_b64: str,
    signature_b64: str,
) -> bytes:
    """Renders an official-style 80G/80GGC tax deduction receipt PDF with embedded CR1 QR code."""
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    width, height = A4

    # Header banner
    c.setFillColor(colors.HexColor("#0F3D2E"))
    c.rect(0, height - 36 * mm, width, 36 * mm, fill=1, stroke=0)

    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 18)
    c.drawString(20 * mm, height - 16 * mm, charity_name)
    c.setFont("Helvetica", 9.5)
    c.drawString(20 * mm, height - 22.5 * mm, f"Charity / Entity PAN: {charity_number}   |   Reg: {registration_80g}")
    if charity_address:
        c.drawString(20 * mm, height - 28 * mm, charity_address[:95])

    # Certificate badge
    c.setFillColor(colors.HexColor("#ECFDF5"))
    c.setStrokeColor(colors.HexColor("#10B981"))
    c.roundRect(width - 68 * mm, height - 29 * mm, 48 * mm, 16 * mm, 3 * mm, fill=1, stroke=1)
    c.setFillColor(colors.HexColor("#065F46"))
    c.setFont("Helvetica-Bold", 10)
    c.drawCentredString(width - 44 * mm, height - 19.5 * mm, f"SECTION {section}")
    c.setFont("Helvetica", 7.5)
    c.drawCentredString(width - 44 * mm, height - 24.5 * mm, "CR-v1 Ed25519 Signed")

    # Title
    y = height - 50 * mm
    c.setFillColor(colors.HexColor("#111827"))
    c.setFont("Helvetica-Bold", 15)
    c.drawString(20 * mm, y, "Cryptographic Donation Receipt")
    c.setFont("Helvetica", 9.5)
    c.setFillColor(colors.HexColor("#4B5563"))
    c.drawString(20 * mm, y - 5.5 * mm, "Tamper-evident income tax deduction receipt verifiable offline via Ed25519.")

    # Main receipt details box
    box_top = y - 13 * mm
    box_height = 82 * mm
    c.setFillColor(colors.HexColor("#F9FAFB"))
    c.setStrokeColor(colors.HexColor("#D1D5DB"))
    c.roundRect(20 * mm, box_top - box_height, width - 40 * mm, box_height, 3 * mm, fill=1, stroke=1)

    rows = [
        ("Receipt Number", receipt_number),
        ("Donor Name", donor_name),
        ("Donation Amount", f"{format_inr(amount_paise)}  ({amount_paise} paise)"),
        ("Donation Date", donation_date),
        ("Financial Year", f"FY {financial_year}"),
        ("Tax Deduction Section", f"Section {section} (Income Tax Act, 1961)"),
        ("Charity Identifier", charity_number),
    ]

    row_y = box_top - 10 * mm
    for label, val in rows:
        c.setFont("Helvetica-Bold", 9.5)
        c.setFillColor(colors.HexColor("#374151"))
        c.drawString(26 * mm, row_y, label)
        c.setFont("Helvetica", 10.5)
        c.setFillColor(colors.HexColor("#111827"))
        c.drawString(75 * mm, row_y, val[:68])
        c.setStrokeColor(colors.HexColor("#E5E7EB"))
        c.line(26 * mm, row_y - 3 * mm, width - 26 * mm, row_y - 3 * mm)
        row_y -= 10.5 * mm

    # QR code & Cryptographic Proof Section
    proof_y = box_top - box_height - 12 * mm
    qr = qrcode.QRCode(version=None, error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=8, border=2)
    qr.add_data(compact_qr)
    qr.make(fit=True)
    qr_img = qr.make_image(fill_color="#0F3D2E", back_color="white").convert("RGB")
    qr_buf = io.BytesIO()
    qr_img.save(qr_buf, format="PNG")
    qr_buf.seek(0)

    qr_size = 52 * mm
    c.setFillColor(colors.white)
    c.setStrokeColor(colors.HexColor("#D1D5DB"))
    c.roundRect(20 * mm, proof_y - qr_size - 4 * mm, qr_size + 4 * mm, qr_size + 4 * mm, 2 * mm, fill=1, stroke=1)
    c.drawImage(ImageReader(qr_buf), 22 * mm, proof_y - qr_size - 2 * mm, width=qr_size, height=qr_size)

    text_x = 82 * mm
    c.setFillColor(colors.HexColor("#0F3D2E"))
    c.setFont("Helvetica-Bold", 11)
    c.drawString(text_x, proof_y - 4 * mm, "Offline Cryptographic Verification")

    c.setFillColor(colors.HexColor("#374151"))
    c.setFont("Helvetica", 8.5)
    c.drawString(text_x, proof_y - 11 * mm, "Scan or paste the QR payload into the Receipt Verifier to confirm")
    c.drawString(text_x, proof_y - 15.5 * mm, "authenticity against the charity's registered Ed25519 public key.")

    c.setFont("Helvetica-Bold", 8)
    c.drawString(text_x, proof_y - 24 * mm, "Signing Key Fingerprint (SHA-256):")
    c.setFont("Courier", 7.5)
    c.drawString(text_x, proof_y - 28.5 * mm, key_fingerprint[:32])
    c.drawString(text_x, proof_y - 32.5 * mm, key_fingerprint[32:])

    c.setFont("Helvetica-Bold", 8)
    c.drawString(text_x, proof_y - 40 * mm, "Ed25519 Signature (Base64):")
    c.setFont("Courier", 7)
    c.drawString(text_x, proof_y - 44.5 * mm, signature_b64[:48])
    c.drawString(text_x, proof_y - 48.5 * mm, signature_b64[48:])

    # Compact QR text & Payload footer
    footer_y = proof_y - qr_size - 16 * mm
    c.setFillColor(colors.HexColor("#6B7280"))
    c.setFont("Helvetica-Bold", 7.5)
    c.drawString(20 * mm, footer_y, "CR-v1 Canonical Payload (Base64):")
    c.setFont("Courier", 6.5)
    c.drawString(20 * mm, footer_y - 4 * mm, payload_b64[:95])
    if len(payload_b64) > 95:
        c.drawString(20 * mm, footer_y - 7.5 * mm, payload_b64[95:190])

    c.setFont("Helvetica-Bold", 7.5)
    c.drawString(20 * mm, footer_y - 14 * mm, "QR Compact String (CR1):")
    c.setFont("Courier", 6)
    for i in range(0, min(len(compact_qr), 300), 100):
        c.drawString(20 * mm, footer_y - (18 + (i // 100) * 3.5) * mm, compact_qr[i : i + 100])

    c.setStrokeColor(colors.HexColor("#E5E7EB"))
    c.line(20 * mm, 20 * mm, width - 20 * mm, 20 * mm)
    c.setFont("Helvetica", 7.5)
    c.setFillColor(colors.HexColor("#6B7280"))
    c.drawString(
        20 * mm,
        14 * mm,
        "Unforged CR-v1 Receipt Verifier | Any modification to receipt fields invalidates the Ed25519 signature.",
    )

    c.showPage()
    c.save()
    return buf.getvalue()
