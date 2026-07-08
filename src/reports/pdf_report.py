import os
from datetime import datetime
from typing import Dict, Any, Optional, List

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    Image,
)

from PIL import Image as PILImage


PDF_DIR = "reports/pdf"
LOGO_PATH = "assets/logo_2.png"


def _ensure_pdf_dir() -> None:
    os.makedirs(PDF_DIR, exist_ok=True)


def _build_pdf_filename(url: str, timestamp: Optional[datetime] = None) -> str:
    if timestamp is None:
        timestamp = datetime.now()

    safe_url = (
        url.replace("https://", "")
        .replace("http://", "")
        .replace("/", "_")
        .replace(":", "_")
        .replace("?", "_")
        .replace("&", "_")
        .replace("=", "_")
    )

    ts_str = timestamp.strftime("%Y%m%d_%H%M%S")
    filename = f"report_{ts_str}_{safe_url}.pdf"
    return os.path.join(PDF_DIR, filename)


def _decision_color(decision: str):
    decision = decision.upper()
    if decision == "SAFE":
        return colors.green
    if decision == "SUSPICIOUS":
        return colors.orange
    if decision == "MALICIOUS":
        return colors.red
    return colors.black


def generate_pdf_report(
    url: str,
    result: Dict[str, Any],
    screenshot_path: Optional[str] = None,
) -> Optional[str]:
    """
    Generate a PDF report for a given URL scan result.

    Args:
        url: scanned URL
        result: dictionary from hybrid_detect()
        screenshot_path: optional screenshot path

    Returns:
        Path to generated PDF or None.
    """
    try:
        _ensure_pdf_dir()

        now = datetime.now()
        pdf_path = _build_pdf_filename(url, now)

        doc = SimpleDocTemplate(
            pdf_path,
            pagesize=A4,
            rightMargin=2 * cm,
            leftMargin=2 * cm,
            topMargin=2 * cm,
            bottomMargin=2 * cm,
        )

        styles = getSampleStyleSheet()
        title_style = styles["Title"]
        normal = styles["Normal"]
        heading = styles["Heading2"]

        subtitle_style = ParagraphStyle(
            name="Subtitle",
            parent=normal,
            fontSize=10,
            textColor=colors.grey,
        )

        # style pour cellules (text wrapping)
        cell_style = ParagraphStyle(
            name="Cell",
            parent=normal,
            fontSize=9,
            leading=11,
        )

        story: List = []

        # ==========================
        # LOGO
        # ==========================
        if os.path.exists(LOGO_PATH):
            logo = Image(LOGO_PATH, width=3 * cm, height=3 * cm)
            logo.hAlign = "LEFT"
            story.append(logo)
            story.append(Spacer(1, 0.5 * cm))

        # ==========================
        # TITLE
        # ==========================
        story.append(Paragraph("HybridShield AI - URL Scan Report", title_style))
        story.append(Spacer(1, 0.3 * cm))

        story.append(
            Paragraph(
                f"Generated on {now.strftime('%Y-%m-%d %H:%M:%S')}",
                subtitle_style,
            )
        )
        story.append(Spacer(1, 0.5 * cm))

        # ==========================
        # URL
        # ==========================
        story.append(Paragraph("<b>Scanned URL:</b>", normal))
        story.append(Paragraph(url, normal))
        story.append(Spacer(1, 0.3 * cm))

        # ==========================
        # SUMMARY
        # ==========================
        decision = result.get("decision", "UNKNOWN")
        confidence = int(result.get("confidence", 0))
        risk_score = int(result.get("risk_score", 0))
        lexical_score = float(result.get("lexical_score", 0.0))
        trusted = bool(result.get("trusted", False))

        data_summary = [
            ["Decision", decision],
            ["Confidence", f"{confidence}%"],
            ["Risk Score", f"{risk_score}/100"],
            ["Lexical Score", f"{lexical_score:.2f}/1.00"],
            ["Trusted Domain", "Yes" if trusted else "No"],
        ]

        summary_table = Table(data_summary, colWidths=[4 * cm, 10 * cm])
        summary_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#0F172A")),
                    ("TEXTCOLOR", (0, 1), (-1, -1), colors.white),
                    ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                    ("FONTSIZE", (0, 0), (-1, -1), 10),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 6),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )

        story.append(summary_table)
        story.append(Spacer(1, 0.7 * cm))

        # ==========================
        # REASONS
        # ==========================
        story.append(Paragraph("Reasons and Signals", heading))

        reasons = result.get("reasons", [])
        if reasons:
            for reason in reasons:
                story.append(Paragraph(f"• {reason}", normal))
        else:
            story.append(Paragraph("No detailed reasons available.", normal))

        story.append(Spacer(1, 0.7 * cm))

        # ==========================
        # SECTIONS
        # ==========================
        def add_section(title: str, key: str):
            story.append(Paragraph(title, heading))
            section_data = result.get(key, {})

            if not section_data:
                story.append(Paragraph("No data available.", normal))
                story.append(Spacer(1, 0.5 * cm))
                return

            rows = []
            for k, v in section_data.items():
                text = str(v)

                # limiter la taille brute pour éviter les lignes de plusieurs centaines de caractères
                max_chars = 300
                if len(text) > max_chars:
                    text = text[:max_chars] + " ..."

                key_p = Paragraph(str(k), cell_style)
                val_p = Paragraph(text, cell_style)
                rows.append([key_p, val_p])

            # total largeur utile ≈ 18 cm (21 - 2 - 2 de marges)
            table = Table(
                rows,
                colWidths=[4 * cm, 10 * cm],
                repeatRows=1,
                splitByRow=1,
            )

            table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                        ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                        ("FONTSIZE", (0, 0), (-1, -1), 9),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("LEFTPADDING", (0, 0), (-1, -1), 4),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                        ("TOPPADDING", (0, 0), (-1, -1), 3),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                    ]
                )
            )

            story.append(table)
            story.append(Spacer(1, 0.7 * cm))

        add_section("DNS Analysis", "dns")
        add_section("WHOIS / RDAP Analysis", "whois")
        add_section("SSL / TLS Analysis", "ssl")
        add_section("Browser Analysis", "browser")
        add_section("HTML Analysis", "html")
        add_section("OCR Analysis", "screenshot")

        # ==========================
        # SCREENSHOT
        # ==========================
        if screenshot_path is None:
            screenshot_path = result.get("browser", {}).get("screenshot_path")

        if screenshot_path and os.path.exists(screenshot_path):
            story.append(Paragraph("Captured Screenshot", heading))
            story.append(Spacer(1, 0.4 * cm))

            try:
                pil_img = PILImage.open(screenshot_path)
                width, height = pil_img.size
                max_width = 16 * cm
                ratio = height / width

                reportlab_img = Image(
                    screenshot_path,
                    width=max_width,
                    height=max_width * ratio,
                )
                reportlab_img.hAlign = "CENTER"
                story.append(reportlab_img)
            except Exception:
                story.append(Paragraph("Unable to load screenshot.", normal))

            story.append(Spacer(1, 0.7 * cm))

        # ==========================
        # BUILD PDF
        # ==========================
        doc.build(story)
        return pdf_path

    except Exception as e:
        print(f"Error generating PDF report: {e}")
        return None