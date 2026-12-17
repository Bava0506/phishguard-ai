"""PDF scan report (Module 7).

The PDF is written in English. ReportLab cannot shape Tamil script correctly, so Tamil
warnings are shown on the web result page (use "Print this page" -> Save as PDF for a
bilingual copy).
"""
import io
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from translations import render_reason, verdict_text, warning_text

COLORS = {"safe": colors.HexColor("#15803d"), "suspicious": colors.HexColor("#b45309"), "phishing": colors.HexColor("#b91c1c")}


def build_pdf(scan: dict, details: dict, user_name: str) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=16 * mm, bottomMargin=16 * mm, title="PhishGuard AI Scan Report")
    ss = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=ss["Title"], fontSize=22, textColor=colors.HexColor("#1e3a8a"), alignment=0)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], textColor=colors.HexColor("#1e3a8a"), spaceBefore=12)
    body = ParagraphStyle("body", parent=ss["BodyText"], fontSize=10.5, leading=15)
    mono = ParagraphStyle("mono", parent=body, fontName="Courier", fontSize=9.5, leading=13)

    label = details["label"]
    verdict_style = ParagraphStyle("v", parent=body, fontSize=18, leading=22, textColor=COLORS[label], fontName="Helvetica-Bold")

    story = [
        Paragraph("PhishGuard AI", h1),
        Paragraph("Phishing Website &amp; QR Code Scan Report", body),
        Spacer(1, 8),
        Table(
            [["Scan ID", str(scan["id"])], ["Scanned by", escape(user_name)],
             ["Date (UTC)", scan["created_at"]], ["Source", "QR code" if scan["input_type"] == "qr" else "Website URL"]],
            colWidths=[35 * mm, 125 * mm],
            style=TableStyle([("FONTSIZE", (0, 0), (-1, -1), 10), ("TEXTCOLOR", (0, 0), (0, -1), colors.grey),
                              ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]),
        ),
        Paragraph("Scanned URL", h2),
        Paragraph(escape(details["url"]), mono),
        Paragraph("Verdict", h2),
        Paragraph(f"{verdict_text(label, 'en')} &nbsp;-&nbsp; risk score {details['score']}/100", verdict_style),
        Spacer(1, 4),
        Paragraph(escape(warning_text(label, "en")), body),
        Paragraph("Why this result?", h2),
    ]
    for r in details["reasons"]:
        story.append(Paragraph("&bull; " + escape(render_reason(r, "en")), body))

    if details.get("factors"):
        story.append(Paragraph("Most influential model factors", h2))
        rows = [["Factor", "Observed value", "Impact on risk"]]
        for f in details["factors"]:
            rows.append([f["label"], str(f["value"]), f"+{f['impact']} pts"])
        story.append(Table(rows, colWidths=[85 * mm, 40 * mm, 35 * mm], style=TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e0e7ff")),
            ("FONTSIZE", (0, 0), (-1, -1), 9.5), ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4)])))

    story += [
        Spacer(1, 14),
        Paragraph("Method: Random Forest classifier on URL lexical features combined with brand-impersonation "
                  "analysis. The link was never opened; only the URL text was analysed. This report is an automated "
                  "risk estimate, not a guarantee of safety.", ParagraphStyle("s", parent=body, fontSize=8.5, textColor=colors.grey)),
    ]
    doc.build(story)
    return buf.getvalue()
