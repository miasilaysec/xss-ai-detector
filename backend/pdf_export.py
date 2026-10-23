from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table
)
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import cm
from io import BytesIO
from datetime import datetime


# ==================================================
# 1️⃣ TEK TARAMA SONUCU PDF
# ==================================================
def generate_scan_pdf(scan_result: dict) -> BytesIO:
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4)

    styles = getSampleStyleSheet()
    elements = []

    elements.append(Paragraph("<b>AI Destekli XSS Analiz Raporu</b>", styles["Title"]))
    elements.append(Spacer(1, 12))
    elements.append(Paragraph(f"Tarih: {datetime.now()}", styles["Normal"]))
    elements.append(Spacer(1, 12))

    mrp = scan_result["most_risky_page"]
    confidence = round(mrp["confidence"] * 100)

    data = [
        ["Hedef URL", mrp["url"]],
        ["Risk Seviyesi", mrp["risk"]],
        ["Confidence (%)", f"{confidence}%"]
    ]

    table = Table(data, colWidths=[6 * cm, 10 * cm])
    elements.append(table)
    elements.append(Spacer(1, 24))

    # =====================
    # GRAFİK (BAR)
    # =====================
    bar_width = 400
    bar_height = 20

    if confidence < 40:
        color = "#16a34a"  # green
    elif confidence < 70:
        color = "#f59e0b"  # orange
    else:
        color = "#dc2626"  # red

    drawing = Drawing(450, 60)

    drawing.add(Rect(0, 20, bar_width, bar_height, fillColor="#e5e7eb"))
    drawing.add(Rect(0, 20, bar_width * (confidence / 100), bar_height, fillColor=color))

    drawing.add(String(0, 45, "XSS Risk Skoru (%)", fontSize=10))
    drawing.add(String(bar_width + 10, 22, f"{confidence}%", fontSize=10))

    elements.append(drawing)

    doc.build(elements)
    buffer.seek(0)
    return buffer


# ==================================================
# 2️⃣ TÜM LOG KAYITLARI PDF
# ==================================================
def generate_logs_pdf(logs: list) -> BytesIO:
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4)

    styles = getSampleStyleSheet()
    elements = []

    elements.append(Paragraph("<b>XSS Tarama Log Raporu</b>", styles["Title"]))
    elements.append(Spacer(1, 12))
    elements.append(Paragraph(f"Oluşturulma Tarihi: {datetime.now()}", styles["Normal"]))
    elements.append(Spacer(1, 20))

    table_data = [["Tarih", "URL", "Risk", "Confidence (%)"]]

    for log in logs:
        table_data.append([
            log.get("date", "-"),
            log.get("url", "-"),
            log.get("risk", "-"),
            f"{round(log.get('confidence', 0) * 100)}%"
        ])

    table = Table(
        table_data,
        colWidths=[4 * cm, 6 * cm, 3 * cm, 3 * cm]
    )

    elements.append(table)

    doc.build(elements)
    buffer.seek(0)
    return buffer
