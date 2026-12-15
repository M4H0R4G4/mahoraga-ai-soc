"""Torna o agente e o backend importáveis para os testes, sem instalar pacotes."""

import sys
from pathlib import Path

AGENT = Path(__file__).resolve().parents[1]
BACKEND = AGENT.parent / "backend"
for path in (AGENT, BACKEND):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))
