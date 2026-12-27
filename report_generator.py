import json
import secrets
from pathlib import Path
from typing import Optional

from PIL import Image as PILImage
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm, mm
from reportlab.platypus import (
    Image as RLImage,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.graphics.shapes import Drawing, Rect, String, Polygon, Circle

from auth import ensure_user_dirs
from config import Config
from database import utc_now_iso
from storage import get_local_path, store_local_file

NAVY = colors.HexColor("#081024")
NAVY_MID = colors.HexColor("#101e42")
ELECTRIC_BLUE = colors.HexColor("#2563eb")
CYAN = colors.HexColor("#00b8e6")
PURPLE = colors.HexColor("#7c3aed")
LIGHT_BG = colors.HexColor("#f3f6fc")
BORDER_COLOR = colors.HexColor("#cbd5e1")
TEXT_DARK = colors.HexColor("#0f172a")
TEXT_MUTED = colors.HexColor("#475569")
SUCCESS = colors.HexColor("#059669")
AMBER = colors.HexColor("#d97706")
SLATE = colors.HexColor("#64748b")


def _classification_color(label: str):
    if label == "High Similarity":
        return SUCCESS
    if label == "Possible Match":
        return AMBER
    return SLATE


def _fit_rl_image(img_path: Optional[Path], max_w: float, max_h: float):
    if not img_path or not img_path.is_file():
        return None
    try:
        with PILImage.open(img_path) as im:
            w, h = im.size
        if w <= 0 or h <= 0:
            return None
        ratio = min(max_w / float(w), max_h / float(h))
        return RLImage(str(img_path), width=w * ratio, height=h * ratio)
    except Exception:
        return None


def _build_score_bar(score: float, classification: str) -> Drawing:
    d = Drawing(17 * cm, 1.35 * cm)
    bar_w = 17 * cm
    # Track
    d.add(Rect(0, 0.35 * cm, bar_w, 0.55 * cm, rx=4, ry=4, fillColor=colors.HexColor("#e2e8f0"), strokeColor=None))
    fill_w = max(0.3 * cm, bar_w * (max(0.0, min(100.0, score)) / 100.0))
    fill_col = _classification_color(classification)
    d.add(Rect(0, 0.35 * cm, fill_w, 0.55 * cm, rx=4, ry=4, fillColor=fill_col, strokeColor=None))
    # Threshold markers
    for pct, label in ((45, "45% Possible"), (75, "75% High")):
        x = bar_w * (pct / 100.0)
        d.add(Rect(x, 0.25 * cm, 1.2, 0.75 * cm, fillColor=NAVY_MID, strokeColor=None))
        d.add(String(x - 16, 0.02 * cm, label, fontSize=7, fillColor=TEXT_MUTED))
    d.add(String(0, 1.02 * cm, f"Composite Similarity Estimate: {score:.1f}%", fontSize=9.5, fontName="Helvetica-Bold", fillColor=TEXT_DARK))
    d.add(String(bar_w - 4.8 * cm, 1.02 * cm, classification.upper(), fontSize=9, fontName="Helvetica-Bold", fillColor=fill_col))
    return d


def _draw_header_footer(canvas, doc, report_uid: str, title_text: str):
    canvas.saveState()
    page_w, page_h = A4

    # Header navy bar
    canvas.setFillColor(NAVY)
    canvas.rect(0, page_h - 2.6 * cm, page_w, 2.6 * cm, fill=1, stroke=0)
    # Accent gradient-like dual stripe
    canvas.setFillColor(CYAN)
    canvas.rect(0, page_h - 2.68 * cm, page_w * 0.55, 0.1 * cm, fill=1, stroke=0)
    canvas.setFillColor(PURPLE)
    canvas.rect(page_w * 0.55, page_h - 2.68 * cm, page_w * 0.45, 0.1 * cm, fill=1, stroke=0)

    # Mini vector shield icon
    sx, sy = 1.9 * cm, page_h - 1.3 * cm
    p = canvas.beginPath()
    p.moveTo(sx, sy + 0.55 * cm)
    p.lineTo(sx + 0.45 * cm, sy + 0.36 * cm)
    p.lineTo(sx + 0.45 * cm, sy - 0.12 * cm)
    p.lineTo(sx, sy - 0.52 * cm)
    p.lineTo(sx - 0.45 * cm, sy - 0.12 * cm)
    p.lineTo(sx - 0.45 * cm, sy + 0.36 * cm)
    p.close()
    canvas.setFillColor(NAVY_MID)
    canvas.setStrokeColor(CYAN)
    canvas.setLineWidth(1.6)
    canvas.drawPath(p, fill=1, stroke=1)
    canvas.setStrokeColor(PURPLE)
    canvas.circle(sx, sy + 0.02 * cm, 0.17 * cm, stroke=1, fill=0)

    # Brand text
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 15)
    canvas.drawString(2.65 * cm, page_h - 1.22 * cm, "PHOTO GUARD AI")
    canvas.setFillColor(colors.HexColor("#93c5fd"))
    canvas.setFont("Helvetica", 8.5)
    canvas.drawString(2.65 * cm, page_h - 1.72 * cm, title_text)

    # Right metadata
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 8.5)
    canvas.drawRightString(page_w - 1.8 * cm, page_h - 1.18 * cm, f"REPORT ID: {report_uid}")
    canvas.setFillColor(colors.HexColor("#cbd5e1"))
    canvas.setFont("Helvetica", 7.8)
    canvas.drawRightString(page_w - 1.8 * cm, page_h - 1.65 * cm, f"Generated (UTC): {utc_now_iso()}")

    # Footer
    canvas.setStrokeColor(BORDER_COLOR)
    canvas.setLineWidth(0.6)
    canvas.line(1.8 * cm, 1.45 * cm, page_w - 1.8 * cm, 1.45 * cm)
    canvas.setFillColor(SLATE)
    canvas.setFont("Helvetica", 7.5)
    canvas.drawString(
        1.8 * cm,
        0.95 * cm,
        "CONFIDENTIAL — PHOTO GUARD AI • Algorithmic similarity estimates are not legal proof of ownership or unauthorized use.",
    )
    canvas.drawRightString(page_w - 1.8 * cm, 0.95 * cm, f"Page {doc.page}")
    canvas.restoreState()


def generate_scan_report_pdf(conn, user_row, detection_row) -> dict:
    user_id = int(user_row["id"])
    dirs = ensure_user_dirs(user_id)
    report_uid = f"RPT-{secrets.token_hex(3).upper()}"
    filename = f"{report_uid}_{detection_row['scan_uid']}.pdf"
    pdf_path = dirs["pdfs"] / filename
    rel_path = f"user_{user_id}/pdfs/{filename}"

    # Look up verification status from detection_history / notifications
    hist = conn.execute(
        "SELECT verification_status, reviewer_notes FROM detection_history WHERE detection_result_id = ? AND user_id = ?",
        (detection_row["id"], user_id),
    ).fetchone()
    verification_status = hist["verification_status"] if hist else "Unreviewed"
    reviewer_notes = (hist["reviewer_notes"] or "") if hist else ""

    # Resolve image files
    ref_path = None
    if detection_row["reference_image_id"]:
        ref_row = conn.execute(
            "SELECT file_path FROM reference_images WHERE id = ? AND user_id = ?",
            (detection_row["reference_image_id"], user_id),
        ).fetchone()
        if ref_row:
            ref_path = get_local_path("reference", ref_row["file_path"])

    test_path = None
    if detection_row["uploaded_image_id"]:
        up_row = conn.execute(
            "SELECT file_path FROM uploaded_images WHERE id = ? AND user_id = ?",
            (detection_row["uploaded_image_id"], user_id),
        ).fetchone()
        if up_row:
            test_path = get_local_path("uploads", up_row["file_path"])
    elif detection_row["discovered_image_path"]:
        test_path = get_local_path("reports", detection_row["discovered_image_path"])

    viz_path = (
        get_local_path("reports", detection_row["match_visualization_path"])
        if detection_row["match_visualization_path"]
        else None
    )

    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=A4,
        leftMargin=1.8 * cm,
        rightMargin=1.8 * cm,
        topMargin=3.2 * cm,
        bottomMargin=1.9 * cm,
        title=f"PHOTO GUARD AI Report - {detection_row['scan_uid']}",
        author="PHOTO GUARD AI",
    )

    styles = getSampleStyleSheet()
    section_heading = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=11.5,
        textColor=NAVY_MID,
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "Body",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=13.5,
        textColor=TEXT_DARK,
    )
    caption_style = ParagraphStyle(
        "Caption",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=8.5,
        textColor=NAVY_MID,
        alignment=1,
    )
    disclaimer_style = ParagraphStyle(
        "Disclaimer",
        parent=styles["Normal"],
        fontName="Helvetica-Oblique",
        fontSize=8.2,
        leading=12,
        textColor=TEXT_MUTED,
    )

    story = []

    # 1. Scan Summary Metadata Table
    story.append(Paragraph("1. Account & Scan Details", section_heading))
    meta_rows = [
        ["Account Holder", f"{user_row['full_name']} (@{user_row['username']})", "Scan ID", detection_row["scan_uid"]],
        ["Email Address", user_row["email"], "Detection Date (UTC)", detection_row["created_at"]],
        ["Organization", user_row["organization"] or "Individual Account", "Verification Status", verification_status],
        ["Source Platform", detection_row["source_name"], "Classification", detection_row["classification"]],
        ["Source URL", detection_row["source_url"] or "Manual Local Upload", "Similarity Estimate", f"{detection_row['similarity_score']:.2f}%"],
    ]
    meta_tbl = Table(meta_rows, colWidths=[3.2 * cm, 5.5 * cm, 3.6 * cm, 4.7 * cm])
    meta_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), LIGHT_BG),
                ("BACKGROUND", (2, 0), (2, -1), LIGHT_BG),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.2),
                ("TEXTCOLOR", (0, 0), (-1, -1), TEXT_DARK),
                ("GRID", (0, 0), (-1, -1), 0.5, BORDER_COLOR),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(meta_tbl)
    story.append(Spacer(1, 0.35 * cm))

    # 2. Score Gauge
    story.append(_build_score_bar(float(detection_row["similarity_score"]), detection_row["classification"]))
    story.append(Spacer(1, 0.25 * cm))

    # 3. Side-by-side Image Evidence
    story.append(Paragraph("2. Image Comparison Evidence", section_heading))
    ref_img_el = _fit_rl_image(ref_path, 7.6 * cm, 5.4 * cm) or Paragraph("<i>Reference image unavailable or deleted.</i>", disclaimer_style)
    test_img_el = _fit_rl_image(test_path, 7.6 * cm, 5.4 * cm) or Paragraph("<i>Compared image unavailable or deleted.</i>", disclaimer_style)

    img_tbl = Table(
        [
            [
                Paragraph(f"ORIGINAL REFERENCE<br/>{detection_row['reference_title_snapshot'][:45]}", caption_style),
                Paragraph(f"DETECTED / COMPARED IMAGE<br/>{detection_row['uploaded_filename_snapshot'][:45]}", caption_style),
            ],
            [ref_img_el, test_img_el],
        ],
        colWidths=[8.5 * cm, 8.5 * cm],
    )
    img_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), LIGHT_BG),
                ("GRID", (0, 0), (-1, -1), 0.6, BORDER_COLOR),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.append(img_tbl)

    if viz_path and viz_path.is_file():
        viz_el = _fit_rl_image(viz_path, 16.8 * cm, 6.2 * cm)
        if viz_el:
            story.append(Spacer(1, 0.25 * cm))
            story.append(Paragraph("ORB Feature Keypoint Correspondence Map", caption_style))
            story.append(Spacer(1, 0.1 * cm))
            viz_box = Table([[viz_el]], colWidths=[17 * cm])
            viz_box.setStyle(
                TableStyle(
                    [
                        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                        ("BACKGROUND", (0, 0), (-1, -1), NAVY),
                        ("TOPPADDING", (0, 0), (-1, -1), 4),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ]
                )
            )
            story.append(viz_box)

    # 4. Algorithm Metrics Table
    story.append(Paragraph("3. AI Algorithm Metric Breakdown", section_heading))
    try:
        details = json.loads(detection_row["algorithm_details_json"] or "{}")
    except ValueError:
        details = {}
    weights = details.get("algorithm_weights", {"phash": 35, "dhash": 25, "orb": 32, "histogram": 8})

    metric_rows = [
        ["Algorithm Component", "Raw Metric", "Component Score", "Weight"],
        ["Perceptual Hashing (pHash)", f"Hamming Distance: {detection_row['phash_distance']} / 64", f"{detection_row['phash_score']:.2f}%", f"{weights.get('phash', 35)}%"],
        ["Difference Hashing (dHash)", f"Hamming Distance: {detection_row['dhash_distance']} / 64", f"{detection_row['dhash_score']:.2f}%", f"{weights.get('dhash', 25)}%"],
        [
            "ORB Feature Matching",
            f"{detection_row['orb_good_matches']} good / {detection_row['orb_inliers']} inliers ({detection_row['orb_total_kp_ref']} vs {detection_row['orb_total_kp_test']} kp)",
            f"{detection_row['orb_score']:.2f}%",
            f"{weights.get('orb', 32)}%",
        ],
        ["HSV Color Histogram", "Normalized 3D Correlation", f"{detection_row['histogram_score']:.2f}%", f"{weights.get('histogram', 8)}%"],
        ["Composite Similarity Score", f"Mode: {details.get('weighting_mode', 'balanced')}", f"{detection_row['similarity_score']:.2f}%", "100%"],
    ]
    metric_tbl = Table(metric_rows, colWidths=[5.1 * cm, 6.2 * cm, 3.3 * cm, 2.4 * cm])
    metric_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY_MID),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("BACKGROUND", (0, -1), (-1, -1), LIGHT_BG),
                ("FONTNAME", (0, -1), (-1, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.2),
                ("GRID", (0, 0), (-1, -1), 0.5, BORDER_COLOR),
                ("ALIGN", (2, 0), (3, -1), "CENTER"),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(metric_tbl)

    # 5. Final Observation & Verification Notes
    story.append(Paragraph("4. Final Observation & Manual Review", section_heading))
    obs_text = detection_row["observation"] or "No additional observation recorded."
    if reviewer_notes:
        obs_text += f"<br/><br/><b>Reviewer Notes:</b> {reviewer_notes}"
    obs_box = Table([[Paragraph(obs_text, body_style)]], colWidths=[17 * cm])
    obs_box.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), LIGHT_BG),
                ("BOX", (0, 0), (-1, -1), 0.8, ELECTRIC_BLUE),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.append(obs_box)
    story.append(Spacer(1, 0.25 * cm))

    disclaimer_box = Table(
        [
            [
                Paragraph(
                    "<b>Important Verification Notice:</b> PHOTO GUARD AI generates similarity estimates using perceptual "
                    "hashing and local feature matching algorithms. These values assist manual investigation and do "
                    "<b>not</b> constitute definitive proof of copyright ownership, identity, or unauthorized image reuse.",
                    disclaimer_style,
                )
            ]
        ],
        colWidths=[17 * cm],
    )
    disclaimer_box.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#fffbeb")),
                ("BOX", (0, 0), (-1, -1), 0.6, AMBER),
                ("LEFTPADDING", (0, 0), (-1, -1), 9),
                ("RIGHTPADDING", (0, 0), (-1, -1), 9),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    story.append(disclaimer_box)

    title_subtitle = f"Image Similarity Detection & Verification Report • {detection_row['scan_uid']}"
    doc.build(
        story,
        onFirstPage=lambda c, d: _draw_header_footer(c, d, report_uid, title_subtitle),
        onLaterPages=lambda c, d: _draw_header_footer(c, d, report_uid, title_subtitle),
    )

    store_local_file("reports", rel_path, pdf_path, "application/pdf")
    fsize = pdf_path.stat().st_size if pdf_path.exists() else 0
    now = utc_now_iso()
    title = f"Detection Report — {detection_row['scan_uid']} ({detection_row['reference_title_snapshot'][:35]})"
    cur = conn.execute(
        """
        INSERT INTO generated_reports
        (report_uid, user_id, detection_result_id, title, filename, file_path, file_size, download_count, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
        """,
        (report_uid, user_id, detection_row["id"], title, filename, rel_path, fsize, now),
    )
    conn.commit()
    return {"id": cur.lastrowid, "report_uid": report_uid, "filename": filename, "file_size": fsize}


def generate_summary_report_pdf(conn, user_row) -> dict:
    user_id = int(user_row["id"])
    dirs = ensure_user_dirs(user_id)
    report_uid = f"SUM-{secrets.token_hex(3).upper()}"
    filename = f"{report_uid}_executive_summary.pdf"
    pdf_path = dirs["pdfs"] / filename
    rel_path = f"user_{user_id}/pdfs/{filename}"

    rows = conn.execute(
        """
        SELECT h.scan_uid, h.reference_image_label, h.uploaded_image_label, h.source_name,
               h.similarity_score, h.classification, h.verification_status, h.scanned_at
        FROM detection_history h
        WHERE h.user_id = ?
        ORDER BY h.scanned_at DESC
        LIMIT 50
        """,
        (user_id,),
    ).fetchall()

    totals = {
        "refs": conn.execute("SELECT COUNT(*) FROM reference_images WHERE user_id = ?", (user_id,)).fetchone()[0],
        "uploads": conn.execute("SELECT COUNT(*) FROM uploaded_images WHERE user_id = ?", (user_id,)).fetchone()[0],
        "scans": conn.execute("SELECT COUNT(*) FROM detection_results WHERE user_id = ?", (user_id,)).fetchone()[0],
        "matches": conn.execute(
            "SELECT COUNT(*) FROM detection_results WHERE user_id = ? AND classification IN ('High Similarity', 'Possible Match')",
            (user_id,),
        ).fetchone()[0],
        "alerts": conn.execute("SELECT COUNT(*) FROM notifications WHERE user_id = ? AND alert_type = 'match'", (user_id,)).fetchone()[0],
    }

    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=A4,
        leftMargin=1.8 * cm,
        rightMargin=1.8 * cm,
        topMargin=3.2 * cm,
        bottomMargin=1.9 * cm,
        title="PHOTO GUARD AI Executive Summary Report",
        author="PHOTO GUARD AI",
    )
    styles = getSampleStyleSheet()
    section_heading = ParagraphStyle(
        "SecHead", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=11.5, textColor=NAVY_MID, spaceBefore=10, spaceAfter=6
    )
    body_style = ParagraphStyle("Bdy", parent=styles["Normal"], fontSize=8.5, textColor=TEXT_DARK, leading=13)

    story = [
        Paragraph("Account Monitoring Executive Summary", section_heading),
        Paragraph(
            f"Prepared for <b>{user_row['full_name']}</b> ({user_row['email']}) — Organization: {user_row['organization'] or 'Personal Workspace'}. "
            "All metrics below reflect live SQLite records isolated to this account.",
            body_style,
        ),
        Spacer(1, 0.3 * cm),
    ]

    kpi_tbl = Table(
        [
            ["Reference Photos", "Uploaded Photos", "Total Scans", "Possible Matches", "Match Alerts"],
            [str(totals["refs"]), str(totals["uploads"]), str(totals["scans"]), str(totals["matches"]), str(totals["alerts"])],
        ],
        colWidths=[3.4 * cm] * 5,
    )
    kpi_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY_MID),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 8),
                ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 1), (-1, 1), 14),
                ("TEXTCOLOR", (0, 1), (-1, 1), ELECTRIC_BLUE),
                ("BACKGROUND", (0, 1), (-1, 1), LIGHT_BG),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("GRID", (0, 0), (-1, -1), 0.5, BORDER_COLOR),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.append(kpi_tbl)
    story.append(Spacer(1, 0.35 * cm))
    story.append(Paragraph("Recent Detection History (Up to 50 Latest Records)", section_heading))

    table_data = [["Scan ID", "Reference", "Compared", "Source", "Score", "Classification", "Status"]]
    if rows:
        for r in rows:
            table_data.append(
                [
                    r["scan_uid"],
                    r["reference_image_label"][:22],
                    r["uploaded_image_label"][:22],
                    r["source_name"][:18],
                    f"{r['similarity_score']:.1f}%",
                    r["classification"],
                    r["verification_status"],
                ]
            )
    else:
        table_data.append(["—", "No detections recorded yet", "", "", "", "", ""])

    hist_tbl = Table(table_data, colWidths=[2.3 * cm, 3.0 * cm, 3.0 * cm, 2.5 * cm, 1.4 * cm, 2.5 * cm, 2.3 * cm], repeatRows=1)
    hist_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY_MID),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 7.2),
                ("GRID", (0, 0), (-1, -1), 0.4, BORDER_COLOR),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(hist_tbl)

    doc.build(
        story,
        onFirstPage=lambda c, d: _draw_header_footer(c, d, report_uid, "Executive Monitoring Summary Report"),
        onLaterPages=lambda c, d: _draw_header_footer(c, d, report_uid, "Executive Monitoring Summary Report"),
    )

    store_local_file("reports", rel_path, pdf_path, "application/pdf")
    fsize = pdf_path.stat().st_size if pdf_path.exists() else 0
    now = utc_now_iso()
    title = f"Executive Summary Report ({now[:10]})"
    cur = conn.execute(
        """
        INSERT INTO generated_reports
        (report_uid, user_id, detection_result_id, title, filename, file_path, file_size, download_count, created_at)
        VALUES (?, ?, NULL, ?, ?, ?, ?, 0, ?)
        """,
        (report_uid, user_id, title, filename, rel_path, fsize, now),
    )
    conn.commit()
    return {"id": cur.lastrowid, "report_uid": report_uid, "filename": filename, "file_size": fsize}
