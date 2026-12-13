# Turns a report structure into JSON, CSV or PDF output.
import csv
import io
import json
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def safe_cell(v):
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s  # CSV formula-injection guard


def to_json(r: dict) -> bytes:
    return json.dumps(r, indent=2, default=str).encode()


def to_csv(r: dict) -> bytes:
    b = io.StringIO()
    w = csv.writer(b)
    w.writerow(["Report", safe_cell(r["title"])])
    w.writerow(["Generated (UTC)", r["generated_at"]])
    w.writerow(["Period (UTC)", r["period"]["since"], r["period"]["until"]])
    w.writerow(["Contains simulated data", r["contains_simulated_data"]])
    for k, v in r["summary"].items():
        w.writerow([safe_cell(k), safe_cell(v)])
    for s in r["sections"]:
        w.writerow([])
        w.writerow([safe_cell(s["heading"])])
        w.writerow(s["columns"])
        for row in s["rows"]:
            w.writerow([safe_cell(c) for c in row])
    return b.getvalue().encode()


def to_pdf(r: dict) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=landscape(A4), leftMargin=12 * mm, rightMargin=12 * mm, topMargin=12 * mm, bottomMargin=14 * mm, title=r["title"])
    st = getSampleStyleSheet()
    small = st["BodyText"].clone("small", fontSize=7, leading=9)
    esc = lambda x: str(x).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    out = [Paragraph(esc(r["title"]), st["Title"]),
           Paragraph(esc(f"Generated {r['generated_at'][:19]} UTC · Period {r['period']['since'][:19]} → {r['period']['until'][:19]} UTC ({r['period']['label']})"), st["BodyText"])]
    if r["contains_simulated_data"]:
        out.append(Paragraph(f"<b>NOTE: this period contains SIMULATED demo data ({r['simulated_event_count']} events).</b>", st["BodyText"]))
    out.append(Spacer(1, 4 * mm))
    for k, v in r["summary"].items():
        out.append(Paragraph(f"<b>{esc(k.replace('_', ' '))}:</b> {esc(v)}", st["BodyText"]))
    for s in r["sections"]:
        out += [Spacer(1, 5 * mm), Paragraph(esc(s["heading"]), st["Heading3"])]
        if not s["rows"]:
            out.append(Paragraph("No data for this period.", st["BodyText"]))
            continue
        data = [[Paragraph(f"<b>{esc(c)}</b>", small) for c in s["columns"]]] + [[Paragraph(esc(c)[:300], small) for c in row] for row in s["rows"][:300]]
        t = Table(data, repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#d9e2f3")), ("GRID", (0, 0), (-1, -1), 0.25, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        out.append(t)

    def footer(c, d):
        c.saveState()
        c.setFont("Helvetica", 7)
        c.drawString(12 * mm, 7 * mm, f"Alixer SIEM · {r['title']} · all times UTC")
        c.drawRightString(landscape(A4)[0] - 12 * mm, 7 * mm, f"Page {d.page}")
        c.restoreState()
    doc.build(out, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()


RENDER = {"json": (to_json, "application/json"), "csv": (to_csv, "text/csv"), "pdf": (to_pdf, "application/pdf")}
