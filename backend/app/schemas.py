from typing import Annotated, Literal

from pydantic import BaseModel, Field, FiniteFloat

Probability = Annotated[float, Field(ge=0, le=1)]
Source = Literal["auto", "siem", "firewall", "endpoint"]
AgentId = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{8,64}$")]


class Feature(BaseModel):
    name: str
    weight: FiniteFloat


class Analysis(BaseModel):
    verdict: Literal["TP", "FP"]
    probability: Probability
    category: str
    probabilities: dict[str, Probability]
    severity: str
    anomaly: Probability
    signals: list[str]
    features: list[Feature]
    iocs: list[str]
    narrative: str


class AnalysisBatch(BaseModel):
    results: list[Analysis]


class SplunkQuery(BaseModel):
    query: str = Field(min_length=1, max_length=1024)


class ForwardAlert(BaseModel):
    alert_id: int = Field(gt=0, le=2147483647)


class StatusChange(BaseModel):
    status: Literal["open", "investigating", "resolved"]


class LiveBatch(BaseModel):
    agent_id: AgentId
    events: list[dict] = Field(min_length=1, max_length=500)


class Process(BaseModel):
    pid: int = Field(ge=0, le=2**31 - 1)
    ppid: int = Field(default=0, ge=0, le=2**31 - 1)
    name: str = Field(default="", max_length=128)
    user: str = Field(default="", max_length=128)
    cpu_percent: float = Field(default=0, ge=0, le=100_000)
    memory_mb: float = Field(default=0, ge=0, le=10_000_000)
    create_time: float = Field(default=0, ge=0, le=4_000_000_000)
    exe: str = Field(default="", max_length=512)
    cmdline: str = Field(default="", max_length=512)
    risk: int = Field(default=0, ge=0, le=100)
    indicators: list[str] = Field(default_factory=list, max_length=24)


class Socket(BaseModel):
    pid: int = Field(default=0, ge=0, le=2**31 - 1)
    process: str = Field(default="", max_length=128)
    status: str = Field(default="", max_length=24)
    local: str = Field(default="", max_length=64)
    remote: str = Field(default="", max_length=64)
    remote_ip: str = Field(default="", max_length=45)
    remote_port: int = Field(default=0, ge=0, le=65535)
    external: bool = False
    risk: int = Field(default=0, ge=0, le=100)
    indicators: list[str] = Field(default_factory=list, max_length=24)


class Heartbeat(BaseModel):
    agent_id: AgentId
    hostname: str = Field(min_length=1, max_length=128)
    os: str = Field(default="", max_length=160)
    ip: str = Field(default="", max_length=45)
    agent_version: str = Field(default="", max_length=32)
    response_enabled: bool = False
    criticality: int = Field(default=3, ge=1, le=5)
    cpu_percent: float = Field(default=0, ge=0, le=100)
    memory_percent: float = Field(default=0, ge=0, le=100)
    process_count: int = Field(default=0, ge=0, le=10_000_000)
    socket_count: int = Field(default=0, ge=0, le=10_000_000)
    collectors: dict[str, str] = Field(default_factory=dict, max_length=16)
    processes: list[Process] = Field(default_factory=list, max_length=500)
    sockets: list[Socket] = Field(default_factory=list, max_length=400)


class CommandResult(BaseModel):
    agent_id: AgentId
    status: Literal["done", "failed"]
    message: str = Field(default="", max_length=512)


class CommandRequest(BaseModel):
    action: Literal["terminate_process"]
    pid: int = Field(gt=0, le=2**31 - 1)
    create_time: float = Field(ge=0, le=4_000_000_000)
    process: str = Field(default="", max_length=128)
    # Ação destrutiva: o servidor exige confirmação explícita do analista.
    confirm: Literal[True]
