"""Assinaturas determinísticas mapeadas para MITRE ATT&CK, aplicadas a eventos reais.

Este módulo não depende de dados de treino. Ele produz o veredito enquanto o
modelo estatístico não tiver sido treinado com um corpus real rotulado, e
também fornece a explicação que acompanha cada decisão do modelo.
"""

import math
import re
from dataclasses import dataclass

from telemetry import Event, has_encoded_text, is_external, signals

C2_PORTS = {4444, 1337, 5555, 8443, 9001}
# Probabilidade de ameaça por regra. A combinação usa a maior força por categoria.
INDICATOR_RULES = {
    "encoded_command": ("Malware Execution", 0.9, "Comando codificado ou ofuscado"),
    "download_cradle": ("Malware Execution", 0.9, "Download seguido de execução"),
    "suspicious_parent": (
        "Malware Execution",
        0.85,
        "Processo filho incomum de aplicativo",
    ),
    "temp_execution": (
        "Malware Execution",
        0.8,
        "Execução a partir de diretório temporário",
    ),
    "user_writable_path": (
        "Malware Execution",
        0.5,
        "Executável em diretório gravável pelo usuário",
    ),
    "suspicious_script": ("Malware Execution", 0.7, "Script com padrões suspeitos"),
    "remote_thread": (
        "Process Injection",
        0.85,
        "Thread remota criada em outro processo",
    ),
    "c2_port": (
        "Command and Control",
        0.7,
        "Conexão para porta comumente usada por C2",
    ),
    "beaconing": (
        "Command and Control",
        0.8,
        "Conexões periódicas para o mesmo destino",
    ),
    "unexpected_network": (
        "Command and Control",
        0.75,
        "Rede iniciada por processo que normalmente não acessa a internet",
    ),
    "connection_spike": (
        "Network Discovery",
        0.6,
        "Pico de novas conexões de rede",
    ),
    "special_privileges": (
        "Privilege Escalation",
        0.7,
        "Privilégios especiais atribuídos a conta de usuário",
    ),
    "sudo_shell": ("Privilege Escalation", 0.75, "Shell executado com privilégios"),
    "service_install": (
        "Create or Modify System Process",
        0.8,
        "Serviço instalado no sistema",
    ),
    "persistence_change": (
        "Persistence",
        0.8,
        "Alteração em mecanismo de inicialização automática",
    ),
    "scheduled_task_change": (
        "Scheduled Task",
        0.7,
        "Tarefa agendada criada ou alterada",
    ),
    "account_change": ("Create Account", 0.7, "Conta ou grupo de usuários alterado"),
    "ransom_extension": (
        "Ransomware",
        0.92,
        "Arquivo renomeado com extensão de criptografia",
    ),
    "large_outbound": (
        "Data Exfiltration",
        0.75,
        "Transferência de saída de grande volume",
    ),
    "remote_service": (
        "Lateral Movement",
        0.7,
        "Serviço remoto acessado por processo incomum",
    ),
}
# Regras para logs de SIEM e firewall enviados por upload ou Splunk.
TEXT_RULES = (
    (
        re.compile(
            r"port scan|varredura de portas|sequential ports|multiple denied connections"
            r"|conex(?:ões|oes) bloqueadas em portas",
            re.IGNORECASE,
        ),
        "Network Discovery",
        0.7,
        "Varredura de portas observada",
    ),
    (
        re.compile(
            r"exfiltra|large (?:outbound )?upload|grande volume|bulk data egress",
            re.IGNORECASE,
        ),
        "Data Exfiltration",
        0.75,
        "Transferência de dados para destino externo",
    ),
    (
        re.compile(
            r"lateral movement|movimenta..o lateral|remote desktop"
            r"|rdp.{0,40}(?:inesperad|unexpected)|winrm"
            r"|smb.{0,40}(?:lateral|abnormal|unusual|incomum)",
            re.IGNORECASE,
        ),
        "Lateral Movement",
        0.7,
        "Acesso remoto entre ativos internos",
    ),
    (
        re.compile(
            r"ransomware|trojan|malware detected|malicious (?:executable|payload)"
            r"|suspicious powershell|execu..o suspeita|processo malicioso",
            re.IGNORECASE,
        ),
        "Malware Execution",
        0.8,
        "Execução de código malicioso sinalizada",
    ),
    (
        re.compile(
            r"unusual location|impossible travel|compromised account"
            r"|localiza..o incomum|origem incomum|conta comprometida",
            re.IGNORECASE,
        ),
        "Valid Accounts",
        0.7,
        "Autenticação com credencial válida em contexto incomum",
    ),
)
FAILURE = re.compile(
    r"failed (?:login|password)|authentication failure|invalid login|login failed"
    r"|falha(?:s)? de (?:login|autentica)|for[çc]a bruta|brute force"
    r"|password spraying|too many authentication",
    re.IGNORECASE,
)
SUCCESS = re.compile(
    r"success|accepted|approved|sucesso|bem.sucedid|autorizad", re.IGNORECASE
)
LOGIN = re.compile(r"login|logon|autentic|auth|sess", re.IGNORECASE)


@dataclass(frozen=True)
class Hit:
    category: str
    strength: float
    reason: str


@dataclass(frozen=True)
class Verdict:
    category: str
    probability: float
    anomaly: float
    severity: str
    reasons: tuple[str, ...]
    contributions: tuple[tuple[str, float], ...]
    distribution: dict[str, float]


def evaluate(event: Event) -> list[Hit]:
    tags = set(event.indicators)
    hits: list[Hit] = []
    if has_encoded_text(event):
        hits.append(
            Hit("Malware Execution", 0.9, "Comando PowerShell codificado ou ofuscado")
        )
    for tag in sorted(tags & INDICATOR_RULES.keys()):
        category, strength, reason = INDICATOR_RULES[tag]
        hits.append(Hit(category, strength, reason))
    if {"mass_file_change", "high_entropy"} <= tags:
        hits.append(
            Hit("Ransomware", 0.9, "Arquivos de alta entropia alterados em massa")
        )
    elif "mass_file_change" in tags:
        hits.append(Hit("Ransomware", 0.45, "Alteração em massa de arquivos"))
    failure = "failed_logon" in tags or bool(FAILURE.search(event.message))
    if failure:
        strength = min(0.9, 0.2 + 0.035 * event.count)
        hits.append(
            Hit(
                "Brute Force",
                strength,
                f"{event.count} falha(s) de autenticação no mesmo intervalo",
            )
        )
    if event.port in C2_PORTS and is_external(event.dst_ip):
        hits.append(
            Hit("Command and Control", 0.55, "Porta usada com frequência por C2")
        )
    if event.bytes >= 100_000_000 and is_external(event.dst_ip):
        hits.append(
            Hit(
                "Data Exfiltration",
                0.75,
                "Volume de saída acima de 100 MB para destino externo",
            )
        )
    if (
        event.unusual_user or event.unusual_peer
    ) and SUCCESS.search(f"{event.action} {event.message}"):
        if LOGIN.search(event.message):
            hits.append(
                Hit(
                    "Valid Accounts",
                    0.65,
                    "Login com origem ou host incomum",
                )
            )
    for pattern, category, strength, reason in TEXT_RULES:
        if pattern.search(event.message):
            hits.append(Hit(category, strength, reason))
    return hits


def severity(category: str, probability: float, criticality: int) -> str:
    if category == "Benign":
        return "Baixo"
    if category == "Ransomware" or (probability >= 0.9 and criticality >= 4):
        return "Crítico"
    if probability >= 0.75 or criticality >= 4:
        return "Alto"
    return "Médio"


def assess(event: Event) -> Verdict:
    """Combina as evidências por categoria. Um risco isolado não vira incidente."""
    notes = signals(event)
    anomaly = min(1.0, 0.02 + 0.18 * len(notes) + 0.12 * len(event.indicators))
    hits = evaluate(event)
    if not hits:
        probability = min(0.45, 0.02 + 0.12 * len(notes))
        return Verdict(
            category="Benign",
            probability=round(probability, 4),
            anomaly=round(anomaly, 4),
            severity="Baixo",
            reasons=(),
            contributions=(),
            distribution={
                "Sem assinatura": round(probability, 4),
                "Benign": round(1 - probability, 4),
            },
        )
    best: dict[str, Hit] = {}
    for hit in hits:
        if hit.category not in best or hit.strength > best[hit.category].strength:
            best[hit.category] = hit
    # Evidências independentes combinam-se como 1 - Π(1 - p).
    remaining = math.prod(1 - hit.strength for hit in best.values())
    probability = round(min(0.99, 1 - remaining), 4)
    top = max(best.values(), key=lambda hit: hit.strength)
    category = top.category if probability >= 0.5 else "Benign"
    ordered = sorted(hits, key=lambda hit: hit.strength, reverse=True)
    reasons = tuple(dict.fromkeys(hit.reason for hit in ordered))
    contributions = tuple((hit.reason, round(hit.strength, 3)) for hit in ordered[:5])
    if category == "Benign":
        distribution = {top.category: probability, "Benign": round(1 - probability, 4)}
    else:
        distribution = {category: probability, "Benign": round(1 - probability, 4)}
    return Verdict(
        category=category,
        probability=probability,
        anomaly=round(anomaly, 4),
        severity=severity(category, probability, event.criticality),
        reasons=reasons,
        contributions=contributions,
        distribution=distribution,
    )
