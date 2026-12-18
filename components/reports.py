from io import BytesIO
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)


def generate_pdf_report(
    scan_type,
    risk_result,
    recommendations,
    ml_result=None
):

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40
    )

    styles = getSampleStyleSheet()

    styles["Title"].textColor = colors.HexColor("#7650D9")

    elements = []

    # Report Header
    elements.append(
        Paragraph("CyberGuarder", styles["Title"])
    )

    elements.append(
        Paragraph(
            "Cybersecurity Analysis Report",
            styles["Heading2"]
        )
    )

    timestamp = datetime.now(timezone.utc).strftime(
        "%d %B %Y | %H:%M UTC"
    )

    elements.append(
        Paragraph(
            f"Generated: {timestamp}",
            styles["Normal"]
        )
    )

    elements.append(Spacer(1, 20))

    # Risk Summary
    elements.append(
        Paragraph("Risk Assessment", styles["Heading2"])
    )

    summary_data = [
        ["Scan Type", scan_type],
        ["Risk Score", f'{risk_result["risk_score"]}/100'],
        ["Risk Level", risk_result["risk_level"]],
        ["Indicators", str(risk_result["indicator_count"])]
    ]

    summary_table = Table(
        summary_data,
        colWidths=[140, 300]
    )

    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1),
         colors.HexColor("#7650D9")),

        ("TEXTCOLOR", (0, 0), (0, -1),
         colors.white),

        ("BACKGROUND", (1, 0), (1, -1),
         colors.HexColor("#F3EFFF")),

        ("GRID", (0, 0), (-1, -1),
         0.5, colors.lightgrey),

        ("PADDING", (0, 0), (-1, -1), 10)
    ]))

    elements.append(summary_table)
    elements.append(Spacer(1, 20))

    # Machine Learning Prediction
    if ml_result:

        elements.append(
            Paragraph(
                "Machine Learning Prediction",
                styles["Heading2"]
            )
        )

        prediction = escape(
            ml_result["prediction"].title()
        )

        confidence = ml_result["phishing_confidence"]

        elements.append(
            Paragraph(
                f"Classification: {prediction}",
                styles["Normal"]
            )
        )

        elements.append(
            Paragraph(
                f"Model phishing score: {confidence:.2%}",
                styles["Normal"]
            )
        )

        elements.append(Spacer(1, 15))

    # Security Indicators
    elements.append(
        Paragraph(
            "Detected Security Indicators",
            styles["Heading2"]
        )
    )

    if risk_result["indicators"]:

        for indicator in risk_result["indicators"]:

            name = escape(indicator["name"])
            severity = escape(indicator["severity"])
            description = escape(indicator["description"])

            elements.append(
                Paragraph(
                    f"<b>{name} ({severity})</b>",
                    styles["Normal"]
                )
            )

            elements.append(
                Paragraph(
                    description,
                    styles["Normal"]
                )
            )

            elements.append(Spacer(1, 8))

    else:

        elements.append(
            Paragraph(
                "No known warning indicators were detected.",
                styles["Normal"]
            )
        )

    elements.append(Spacer(1, 15))

    # Recommendations
    elements.append(
        Paragraph(
            "Safety Recommendations",
            styles["Heading2"]
        )
    )

    for recommendation in recommendations:

        elements.append(
            Paragraph(
                "- " + escape(recommendation),
                styles["Normal"]
            )
        )

        elements.append(Spacer(1, 6))

    # Disclaimer
    elements.append(Spacer(1, 20))

    elements.append(
        Paragraph(
            "Disclaimer: CyberGuarder provides a preliminary "
            "security assessment. A low risk score does not "
            "guarantee safety. Machine learning predictions "
            "are not definitive proof of malicious activity.",
            styles["Italic"]
        )
    )

    document.build(elements)

    return buffer.getvalue()