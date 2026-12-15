"""Defensive ATT&CK hypotheses and incident association in event time."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .database import Alert, Event, Incident
from .schemas import Analysis


@dataclass(frozen=True)
class Technique:
    code: str
    name: str
    tactic: str
    title: str
    weight: float
    response: tuple[str, ...]


# Names and parent techniques: https://attack.mitre.org/techniques/{code}/
# Weight and response are local policy, not scores published by MITRE.
TECHNIQUES = {
    "Brute Force": Technique(
        "T1110",
        "Brute Force",
        "Credential Access",
        "Tentativas de força bruta",
        0.65,
        (
            "Confirme com o titular as falhas e os sucessos de autenticação.",
            "Revise MFA e solicite o bloqueio temporário da origem se o abuso for confirmado.",
        ),
    ),
    "Malware Execution": Technique(
        "T1059",
        "Command and Scripting Interpreter",
        "Execution",
        "Execução suspeita de script",
        0.9,
        (
            "Confira a cadeia de processos e a assinatura do arquivo no EDR.",
            "Se confirmado, solicite o isolamento do ativo e preserve os artefatos para análise.",
        ),
    ),
    "Data Exfiltration": Technique(
        "T1041",
        "Exfiltration Over C2 Channel",
        "Exfiltration",
        "Possível exfiltração de dados",
        1.0,
        (
            "Valide o destino e o volume transferido com o responsável pelos dados.",
            "Verifique indícios de canal de comando e controle e restrinja o destino não autorizado.",
        ),
    ),
    "Lateral Movement": Technique(
        "T1021",
        "Remote Services",
        "Lateral Movement",
        "Movimento lateral",
        0.9,
        (
            "Revise as sessões remotas e a autorização entre os ativos.",
            "Contenha as sessões indevidas e revise os privilégios da conta afetada.",
        ),
    ),
    "Valid Accounts": Technique(
        "T1078",
        "Valid Accounts",
        "Initial Access",
        "Uso anômalo de conta válida",
        0.75,
        (
            "Confirme a identidade do titular por um canal independente.",
            "Se houver uso indevido, revogue as sessões e solicite a troca das credenciais.",
        ),
    ),
    "Network Discovery": Technique(
        "T1046",
        "Network Service Discovery",
        "Discovery",
        "Descoberta de serviços de rede",
        0.4,
        (
            "Verifique se a origem pertence ao inventário de ferramentas autorizadas.",
            "Revise a segmentação e investigue os ativos de destino.",
        ),
    ),
    "Persistence": Technique(
        "T1547.001",
        "Registry Run Keys / Startup Folder",
        "Persistence",
        "Persistência por chave de inicialização",
        0.8,
        (
            "Compare o comando registrado com a assinatura e a origem do binário.",
            "Remova a persistência não autorizada após preservar a evidência.",
        ),
    ),
    "Create or Modify System Process": Technique(
        "T1543",
        "Create or Modify System Process",
        "Persistence",
        "Serviço ou processo de sistema criado",
        0.8,
        (
            "Confirme o serviço, o caminho do binário e o responsável pela instalação.",
            "Se não autorizado, pare o serviço e preserve o binário para análise.",
        ),
    ),
    "Scheduled Task": Technique(
        "T1053.005",
        "Scheduled Task",
        "Persistence",
        "Tarefa agendada suspeita",
        0.7,
        (
            "Verifique a ação, o gatilho e o autor da tarefa agendada.",
            "Se não autorizada, desative a tarefa e revise as credenciais usadas.",
        ),
    ),
    "Create Account": Technique(
        "T1136",
        "Create Account",
        "Persistence",
        "Criação ou alteração de conta",
        0.7,
        (
            "Confirme a criação ou a alteração de conta com o administrador do ativo.",
            "Se não autorizada, desabilite a conta e revise os grupos privilegiados.",
        ),
    ),
    "Privilege Escalation": Technique(
        "T1548",
        "Abuse Elevation Control Mechanism",
        "Privilege Escalation",
        "Elevação de privilégios",
        0.75,
        (
            "Revise o comando executado com privilégios e quem o solicitou.",
            "Se indevido, remova o acesso elevado e investigue a conta de origem.",
        ),
    ),
    "Process Injection": Technique(
        "T1055",
        "Process Injection",
        "Defense Evasion",
        "Injeção em processo legítimo",
        0.85,
        (
            "Analise o processo alvo e as threads criadas com o EDR ou memória.",
            "Se confirmado, isole o ativo e preserve a memória para análise.",
        ),
    ),
    "Command and Control": Technique(
        "T1071",
        "Application Layer Protocol",
        "Command and Control",
        "Comunicação de comando e controle",
        0.9,
        (
            "Valide o destino remoto, a frequência das conexões e o processo de origem.",
            "Se confirmado, bloqueie o destino e isole o ativo.",
        ),
    ),
    "Ransomware": Technique(
        "T1486",
        "Data Encrypted for Impact",
        "Impact",
        "Criptografia de arquivos em massa",
        1.0,
        (
            "Isole imediatamente o ativo da rede e interrompa o processo responsável.",
            "Preserve as amostras, verifique backups íntegros e acione a resposta a incidentes.",
        ),
    ),
}
UNMAPPED = Technique(
    "",
    "",
    "",
    "Comportamento anômalo",
    0.0,
    ("Valide o evento com o responsável pelo ativo.",),
)
# Sub-technique for scripts run through PowerShell, the case the agent reports most often.
POWERSHELL = Technique(
    "T1059.001",
    "PowerShell",
    "Execution",
    "Execução suspeita de PowerShell",
    0.9,
    (
        "Confira o comando decodificado e o processo pai no EDR.",
        "Se confirmado, solicite o isolamento do ativo e preserve o script para análise.",
    ),
)
WINDOW = timedelta(minutes=30)
UNKNOWN = {"", "-", "unknown", "desconhecido", "n/a", "0.0.0.0", "::"}


def is_powershell(payload: dict) -> bool:
    text = " ".join(
        str(payload.get(field, ""))
        for field in ("process", "image_path", "command_line", "event_type")
    ).lower()
    return "powershell" in text or "pwsh" in text


def technique_for(category: str, payload: dict) -> Technique:
    """Parent technique by category; the PowerShell sub-technique when the event is PowerShell."""
    if category == "Malware Execution" and is_powershell(payload):
        return POWERSHELL
    return TECHNIQUES.get(category, UNMAPPED)


def risk_score(analysis: Analysis, criticality: int, technique: Technique) -> int:
    score = (
        40 * analysis.probability
        + 20 * analysis.anomaly
        + 20 * criticality / 5
        + 20 * technique.weight
    )
    return min(100, max(0, round(score)))


def keys(event: Event):
    for field in ("host", "src_ip", "username"):
        value = getattr(event, field).casefold()
        if value not in UNKNOWN:
            yield (field, value)


def instant(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


class Correlator:
    """Find the nearest open chain sharing an entity within 30 minutes."""

    def __init__(self):
        self.by_entity = defaultdict(list)
        self.changed = set()

    def remember(self, event: Event, incident: Incident):
        for entity in keys(event):
            self.by_entity[entity].append((instant(event.observed_at), incident))

    async def load(self, session: AsyncSession, first: datetime, last: datetime):
        query = (
            select(Event, Incident)
            .join(Alert, Event.id == Alert.id)
            .join(Incident, Alert.incident_id == Incident.id)
            .where(
                Event.observed_at.between(first - WINDOW, last + WINDOW),
                Incident.status != "resolved",
            )
            .order_by(Event.observed_at, Event.id)
        )
        for event, incident in await session.execute(query):
            self.remember(event, incident)

    def attach(self, event: Event, technique: Technique, risk: int) -> Incident:
        ts = event.observed_at
        candidates = (
            (abs(ts - when), incident)
            for entity in keys(event)
            for when, incident in self.by_entity[entity]
            if abs(ts - when) <= WINDOW
        )
        best = min(candidates, key=lambda pair: pair[0], default=None)
        if best is None:
            incident = Incident(
                first_seen=ts,
                last_seen=ts,
                risk=risk,
                title=technique.title,
                host=event.host or event.src_ip or "Desconhecido",
                status="open",
                alert_count=0,
                recommendations=[],
            )
        else:
            incident = best[1]
            if risk > incident.risk:
                incident.title = technique.title
                incident.risk = risk
            incident.first_seen = min(instant(incident.first_seen), ts)
            incident.last_seen = max(instant(incident.last_seen), ts)
        incident.alert_count += 1
        incident.recommendations = list(
            dict.fromkeys([*incident.recommendations, *technique.response])
        )
        self.remember(event, incident)
        self.changed.add(incident)
        return incident
