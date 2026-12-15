"""Esquema de entrada e transformações compartilhados por regras, treino e inferência.

Os campos de endpoint vêm do agente nativo (agent/). Logs de SIEM e firewall
não os preenchem, e nesse caso permanecem com os valores padrão.
"""

import os
import re
from ipaddress import ip_address
from math import log1p
from pathlib import Path
from typing import Annotated, Literal
from zoneinfo import ZoneInfo

import numpy as np
from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    StringConstraints,
    field_validator,
)
from scipy.sparse import csr_matrix, hstack
from sklearn.feature_extraction.text import TfidfVectorizer

MODEL_PATH = Path(__file__).resolve().parent / "models" / "engine.joblib"
ZONE = ZoneInfo(os.environ.get("SOC_TIMEZONE", "America/Sao_Paulo"))
KNOWN_PORTS = {
    0,
    22,
    25,
    53,
    80,
    123,
    135,
    139,
    389,
    443,
    445,
    636,
    993,
    3389,
    8080,
    8443,
}
REMOTE_SERVICE_PORTS = {135, 139, 445, 3389, 5985, 5986}
CLEAN = r"^[^\x00-\x1f\x7f-\x9f -‮⁦-⁩]*$"
Label = Annotated[str, StringConstraints(max_length=128, pattern=CLEAN)]
Text = Annotated[str, StringConstraints(max_length=4096, pattern=CLEAN)]
Digest = Annotated[str, StringConstraints(pattern=r"^(?:[0-9a-f]{64})?$")]
Address = IPvAnyAddress | Literal[""]

# Indicadores locais produzidos pelo agente. O motor os trata como evidências.
INDICATORS = frozenset(
    {
        "encoded_command",
        "download_cradle",
        "suspicious_parent",
        "temp_execution",
        "user_writable_path",
        "unexpected_network",
        "c2_port",
        "beaconing",
        "connection_spike",
        "failed_logon",
        "special_privileges",
        "sudo_shell",
        "service_install",
        "persistence_change",
        "scheduled_task_change",
        "account_change",
        "remote_thread",
        "mass_file_change",
        "high_entropy",
        "ransom_extension",
        "remote_service",
        "large_outbound",
        "suspicious_script",
    }
)
# Argumento base64 longo após -enc/-EncodedCommand. Um "-e" curto isolado é comum.
ENCODED = re.compile(
    r"\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/]{16,}={0,2}(?=\s|$)"
    r"|frombase64string|\b(?:iex|invoke-expression)\b"
    r"|\bbase64\s+(?:-d|--decode)\b",
    re.IGNORECASE,
)
DOWNLOAD_CRADLE = re.compile(
    r"\b(?:curl|wget)\b[^|]*\|\s*(?:ba|z|da)?sh\b|\bdownloadstring\b|"
    r"\bdownloadfile\b|\binvoke-webrequest\b|\bcertutil\b.*-urlcache",
    re.IGNORECASE,
)
LOGIN_WORDS = re.compile(
    r"login|logon|autentic|auth|acesso|sessão|session|password|senha",
    re.IGNORECASE,
)


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    timestamp: AwareDatetime
    source: Literal["siem", "firewall", "endpoint"]
    host: Label
    user: Label
    src_ip: Address
    dst_ip: Address
    port: int = Field(ge=0, le=65535)
    bytes: int = Field(ge=0, le=2**63 - 1)
    action: Label
    message: str = Field(min_length=1, max_length=4096, pattern=CLEAN)
    criticality: int = Field(ge=1, le=5)
    geo: Label
    reputation: Label
    count: int = Field(ge=1, le=2**63 - 1)
    recent_count: int = Field(default=0, ge=0, le=10**24)
    baseline_count: float = Field(default=0, ge=0, le=10**24)
    unusual_peer: bool = False
    unusual_user: bool = False
    event_type: Label = ""
    pid: int = Field(default=0, ge=0, le=2**31 - 1)
    ppid: int = Field(default=0, ge=0, le=2**31 - 1)
    process: Label = ""
    parent_name: Label = ""
    image_path: Text = ""
    sha256: Digest = ""
    command_line: Text = ""
    script_block: Text = ""
    ancestors: list[Label] = Field(default_factory=list, max_length=8)
    indicators: list[Label] = Field(default_factory=list, max_length=24)

    @field_validator("timestamp")
    @classmethod
    def valid_year(cls, value):
        if not 1970 <= value.year <= 9998:
            raise ValueError("Ano fora do intervalo de análise.")
        return value

    @field_validator("src_ip", "dst_ip", mode="before")
    @classmethod
    def valid_address(cls, value):
        if not isinstance(value, str) or "%" in value or len(value) > 45:
            raise ValueError("Endereço IP inválido.")
        return value


class Batch(BaseModel):
    events: list[Event] = Field(min_length=1, max_length=1000)


def off_hours(event: Event) -> bool:
    return not 6 <= event.timestamp.astimezone(ZONE).hour < 22


def frequency_ratio(event: Event) -> float:
    # Um denominador baixo nunca deve transformar um evento isolado em um pico.
    return max(event.recent_count, event.count) / max(1, event.baseline_count or 5)


def is_external(address: str) -> bool:
    if not address:
        return False
    addr = ip_address(address)
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
    )


def signals(event: Event) -> list[str]:
    """Sinais comportamentais calculados a partir do histórico real do host."""
    notes = []
    if frequency_ratio(event) >= 3 and max(event.recent_count, event.count) >= 10:
        notes.append("Pico de eventos")
    if off_hours(event) and (event.user or LOGIN_WORDS.search(event.message)):
        notes.append("Acesso fora de horário")
    if event.unusual_peer:
        notes.append("Comunicação atípica")
    if event.unusual_user:
        notes.append("Usuário em novo host")
    if event.port not in KNOWN_PORTS:
        notes.append("Porta incomum")
    if event.bytes >= 100_000_000:
        notes.append("Volume de saída elevado")
    return notes


def has_encoded_text(event: Event) -> bool:
    text = f"{event.command_line} {event.script_block}"
    return bool(ENCODED.search(text) or DOWNLOAD_CRADLE.search(text))


def features(e: Event) -> dict[str, float]:
    # Escalas limitadas para que os atributos de contexto não dominem o TF-IDF.
    tags = set(e.indicators)
    return {
        "Ocorrências": min(log1p(e.count - 1) / 5, 1.0),
        "Volume em bytes": min(log1p(e.bytes) / 22, 1.0),
        "Transferência volumosa": float(e.bytes >= 100_000_000),
        "Variação de frequência": min(log1p(frequency_ratio(e)) / 5, 1.0),
        "Porta incomum": float(e.port not in KNOWN_PORTS),
        "Fora de horário": float(off_hours(e)),
        "Novo destino": float(e.unusual_peer),
        "Novo host para usuário": float(e.unusual_user),
        "Reputação suspeita": float(e.reputation.casefold() == "suspeita"),
        "Serviço remoto": float(
            e.port in REMOTE_SERVICE_PORTS or "remote_service" in tags
        ),
        "Canal SSH": float(e.port == 22),
        "Comando codificado": float(has_encoded_text(e)),
        "Processo pai suspeito": float("suspicious_parent" in tags),
        "Caminho temporário": float(
            bool(tags & {"temp_execution", "user_writable_path"})
        ),
        "Conexão C2": float(bool(tags & {"c2_port", "beaconing"})),
        "Falhas de logon": float("failed_logon" in tags),
        "Alteração de persistência": float(
            bool(
                tags
                & {"persistence_change", "service_install", "scheduled_task_change"}
            )
        ),
        "Arquivos em massa": float(
            bool(tags & {"mass_file_change", "high_entropy", "ransom_extension"})
        ),
    }


def corpus(e: Event) -> str:
    # Linha de comando e ScriptBlockText entram no TF-IDF junto da mensagem.
    return " ".join(
        part
        for part in (e.action, e.message, e.process, e.command_line, e.script_block)
        if part
    )


def matrices(events: list[Event], vectorizer: TfidfVectorizer, *, fit=False):
    texts = [corpus(e) for e in events]
    tokens = vectorizer.fit_transform(texts) if fit else vectorizer.transform(texts)
    rows = [features(e) for e in events]
    numeric = np.array([list(row.values()) for row in rows])
    names = [*vectorizer.get_feature_names_out(), *rows[0].keys()]
    classifier = hstack([tokens, csr_matrix(numeric * 0.42)], format="csr")
    assets = csr_matrix([[e.criticality / 5] for e in events])
    severity = hstack([classifier, assets], format="csr")
    return classifier, numeric, severity, names


HASH = re.compile(r"\b(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})\b", re.IGNORECASE)
DOMAIN = re.compile(
    r"(?<![\w.-])(?:[a-z0-9][a-z0-9-]{0,62}\.){1,12}[a-z]{2,24}(?![\w-])", re.IGNORECASE
)
ADDRESS = re.compile(
    r"(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])"
    r"|(?<![\w.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?!\w)",
    re.IGNORECASE,
)
NON_DOMAIN = {"exe", "dll", "sys", "bat", "cmd", "zip", "sh", "pdf", "log", "txt"}


def indicators(event: Event) -> list[str]:
    """Retorna observáveis candidatos, sem acessar URLs nem fazer consultas DNS."""
    values = [str(ip) for ip in (event.src_ip, event.dst_ip) if ip]
    if event.sha256:
        values.append(event.sha256)
    if event.image_path:
        values.append(event.image_path)
    for match in ADDRESS.finditer(f"{event.message} {event.command_line}"):
        try:
            values.append(str(ip_address(match.group())))
        except ValueError:
            pass
    values.extend(m.group().lower() for m in HASH.finditer(event.message))
    for match in DOMAIN.finditer(f"{event.message} {event.command_line}"):
        name = match.group().lower()
        if (
            len(name) <= 253
            and name != event.user.casefold()
            and name.rsplit(".", 1)[1] not in NON_DOMAIN
        ):
            values.append(name)
    return list(dict.fromkeys(values))[:32]
