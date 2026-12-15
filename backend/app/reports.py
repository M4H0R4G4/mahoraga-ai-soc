"""Generate an immutable incident brief and render only the saved snapshot."""

import html
import re
from datetime import UTC, datetime
from io import BytesIO

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

from .database import Incident, Report

SECTIONS = (
    ("summary", "Resumo executivo"),
    ("timeline", "Linha do tempo dos eventos"),
    ("techniques", "Táticas e técnicas MITRE ATT&CK"),
    ("iocs", "Indicadores de comprometimento para validação"),
    ("recommendations", "Plano de remediação"),
)


def snapshot(incident: Incident, alerts: list[dict]) -> Report:
    techniques, iocs, hosts, timeline = [], [], set(), []
    for alert in alerts:
        event = alert["event"]
        analysis = alert["analysis"]
        if event["host"]:
            hosts.add(event["host"])
        code = alert["technique"]
        if code:
            techniques.append(f"{code} - {alert['technique_name']} ({alert['tactic']})")
        iocs.extend(analysis["iocs"])
        timeline.append(
            {
                "timestamp": event["timestamp"],
                "message": f"{analysis['narrative']} Risco {alert['risk']}/100. Registro - {event['message']}",
            }
        )
    state = {
        "open": "Aberto",
        "investigating": "Em investigação",
        "resolved": "Resolvido",
    }
    observations = sum(item["event"]["count"] for item in alerts)
    n = len(alerts)
    subject = "Um alerta reúne" if n == 1 else f"{n} alertas correlacionados reúnem"
    count = "uma ocorrência" if observations == 1 else f"{observations} ocorrências"
    assets = "Ativos observados" if len(hosts) > 1 else "Ativo observado"
    summary = (
        f"{subject} {count}. {assets} - {', '.join(sorted(hosts)) or incident.host}. "
        f"Risco máximo de {incident.risk}/100. Estado na emissão - {state[incident.status]}. "
        "As hipóteses geradas pela IA exigem validação pela equipe SOC."
    )
    return Report(
        incident_id=incident.id,
        created_at=datetime.now(UTC),
        title=incident.title,
        detail={
            "summary": summary,
            "timeline": timeline,
            "techniques": list(dict.fromkeys(techniques)),
            "iocs": list(dict.fromkeys(iocs)),
            "recommendations": incident.recommendations,
        },
    )


def readable(timestamp: str) -> str:
    return (
        datetime.fromisoformat(timestamp)
        .astimezone(UTC)
        .strftime("%d/%m/%Y %H:%M:%S UTC")
    )


def section_items(data, key):
    if key == "summary":
        return [data[key]]
    if key == "timeline":
        return [
            f"{readable(item['timestamp'])} - {item['message']}" for item in data[key]
        ]
    return data[key] or ["Nenhum identificado."]


def md_safe(value: str) -> str:
    return re.sub(r"([\\\x60*_\[\]()!#|{}~])", r"\\\1", html.escape(value, quote=False))


def markdown(data: dict) -> str:
    lines = [
        f"# {md_safe(data['title'])}",
        f"Mahoraga AI SOC  /  Incidente {data['incident_id']}  /  {readable(data['created_at'])}",
    ]
    for key, title in SECTIONS:
        lines.append(f"## {title}")
        prefix = "" if key == "summary" else "- "
        lines.append(
            "\n".join(prefix + md_safe(text) for text in section_items(data, key))
        )
    return "\n\n".join(lines) + "\n"


def _page(canvas, document):
    width, height = A4
    canvas.saveState()
    canvas.setFillColor(colors.HexColor("#087763"))
    canvas.rect(48, height - 53, 5, 16, fill=1, stroke=0)
    canvas.setFont("Helvetica-Bold", 11)
    canvas.drawString(62, height - 49, "MAHORAGA   /   AI SOC")
    canvas.setFillColor(colors.HexColor("#4c6876"))
    canvas.setFont("Courier", 9)
    canvas.drawRightString(width - 48, height - 49, "RELATÓRIO DE INCIDENTE")
    canvas.setStrokeColor(colors.HexColor("#c5d9d6"))
    canvas.line(48, 50, width - 48, 50)
    canvas.drawString(48, 32, "USO INTERNO   /   SOC")
    canvas.drawRightString(width - 48, 32, f"Pág. {document.page}")
    canvas.restoreState()


def pdf(data: dict) -> bytes:
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        title=data["title"],
        author="Mahoraga AI SOC",
        leftMargin=42,
        rightMargin=42,
        topMargin=69,
        bottomMargin=60,
    )
    heading = ParagraphStyle(
        "Title",
        fontName="Helvetica-Bold",
        textColor="#112634",
        fontSize=21,
        leading=26,
        spaceAfter=6,
        keepWithNext=True,
    )
    meta = ParagraphStyle(
        "Meta", fontName="Courier", textColor="#4c6876", fontSize=10, leading=13
    )
    section = ParagraphStyle(
        "Section",
        fontName="Helvetica-Bold",
        textColor="#087763",
        fontSize=12,
        leading=16,
        spaceBefore=12,
        spaceAfter=5,
        keepWithNext=True,
    )
    body = ParagraphStyle(
        "Body",
        fontName="Helvetica",
        textColor="#233f50",
        fontSize=10,
        leading=14,
        spaceAfter=5,
        splitLongWords=True,
    )
    story = [
        Paragraph(html.escape(data["title"]), heading),
        Paragraph(
            f"INC-{data['incident_id']:04d}   /   {readable(data['created_at'])}", meta
        ),
        Spacer(1, 6),
    ]
    for number, (key, label) in enumerate(SECTIONS, 1):
        story.append(Paragraph(f"{number:02d} &nbsp; {html.escape(label)}", section))
        for item in section_items(data, key):
            # Keep unsupported glyphs visible as escapes in the standard PDF fonts.
            content = html.escape(
                item.encode("cp1252", "backslashreplace").decode("cp1252")
            )
            story.append(Paragraph(content, body))
    doc.build(story, onFirstPage=_page, onLaterPages=_page)
    return buffer.getvalue()
