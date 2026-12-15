"""Cria o arquivo .env local ou completa um existente com os segredos que faltam.

Nunca imprime valores de segredo e nunca troca um valor já definido.
"""

from pathlib import Path
from secrets import token_hex

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / ".env"
TEMPLATE = ROOT / ".env.example"
# Segredos gerados quando a chave está ausente ou vazia.
SECRETS = (
    "POSTGRES_PASSWORD",
    "JWT_SECRET",
    "ADMIN_PASSWORD",
    "ANALYST_PASSWORD",
    "AGENT_TOKEN",
)
# Chaves do laboratório antigo, com dados sintéticos. Podem ser removidas do .env.
OBSOLETE = ("SIMULATOR_TOKEN", "SIMULATOR_HEC_TOKEN", "SEED_DEMO", "DEMO_ACCESS")


def key_of(line: str) -> str:
    if line.lstrip().startswith("#"):
        return ""
    return line.partition("=")[0].strip()


def create() -> None:
    lines = []
    for line in TEMPLATE.read_text(encoding="utf-8").splitlines():
        if key_of(line) in SECRETS and line.rstrip().endswith("="):
            line = f"{key_of(line)}={token_hex(32)}"
        lines.append(line)
    with TARGET.open("x", encoding="utf-8") as env:
        env.write("\n".join(lines) + "\n")
    TARGET.chmod(0o600)
    print("Arquivo .env criado com credenciais locais novas. Mantenha esse arquivo privado.")


def complete() -> None:
    lines = TARGET.read_text(encoding="utf-8-sig").splitlines()
    present = {key_of(line): line for line in lines if key_of(line)}
    added = []
    for key in SECRETS:
        if key in present and present[key].partition("=")[2].strip():
            continue
        value = f"{key}={token_hex(32)}"
        if key in present:
            lines[lines.index(present[key])] = value
        else:
            lines.append(value)
        added.append(key)
    if added:
        TARGET.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print("Segredos criados no .env: " + ", ".join(added) + ". Valores não exibidos.")
    else:
        print("O .env já contém todos os segredos necessários. Nenhuma alteração foi feita.")
    old = [key for key in OBSOLETE if key in present]
    if old:
        print(
            "Chaves de laboratório antigo ainda presentes (podem ser removidas): "
            + ", ".join(old)
        )


def main() -> None:
    if TARGET.exists():
        complete()
    else:
        create()


if __name__ == "__main__":
    main()
