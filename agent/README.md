# Agente nativo do Mahoraga

O agente roda na máquina monitorada e envia telemetria real ao backend. Ele não gera eventos, não simula dados e não lê nada que não exista no sistema.

## Requisitos

- Python 3.13 ou superior.
- Windows 11 ou Linux com `systemd`/`journald`.
- `AGENT_TOKEN` com pelo menos 32 bytes, igual ao configurado no backend. Gere com `python docker/init_env.py`, que completa o `.env` sem alterar os valores existentes.

```powershell
.\.venv\Scripts\python.exe -m pip install -r agent\requirements.txt
```

## Execução

Com a pilha no ar (Docker ou `scripts/dev.py`):

```powershell
.\.venv\Scripts\python.exe agent\mahoraga_agent.py
```

Para validar a configuração e os coletores sem enviar nada:

```powershell
.\.venv\Scripts\python.exe agent\mahoraga_agent.py --check
```

O agente lê apenas a linha `AGENT_TOKEN` do `.env` da raiz. As outras chaves do arquivo não são carregadas. O valor do token nunca é impresso.

## Configuração

| Variável | Padrão | Função |
| --- | --- | --- |
| `MAHORAGA_URL` | `http://127.0.0.1:8080` | Endereço da interface. Use `http://127.0.0.1:8080` com Docker ou `http://127.0.0.1:5173` com `scripts/dev.py`. |
| `AGENT_TOKEN` | do `.env` | Segredo compartilhado com o backend. |
| `MAHORAGA_ALLOW_RESPONSE` | `0` | Quando `1`, o backend pode enviar ao agente o comando de encerrar processo. Desligado por padrão. |
| `MAHORAGA_CRITICALITY` | `3` | Criticidade do host de 1 a 5, usada na priorização dos alertas. |
| `MAHORAGA_HEARTBEAT_SECONDS` | `10` | Intervalo do heartbeat, de 2 a 300 segundos. |
| `MAHORAGA_FLUSH_SECONDS` | `2` | Intervalo de envio dos eventos, de 0,5 a 60 segundos. |
| `MAHORAGA_WATCH_DIRS` | Desktop, Documentos e Downloads | Diretórios separados por `;` (Windows) ou `:` (Linux) monitorados pelo coletor de arquivos. |
| `MAHORAGA_LOG_LEVEL` | `INFO` | Nível de log do próprio agente. |

O identificador do agente fica em `agent/.state/agent_id` e é criado na primeira execução. A pasta `.state` está no `.gitignore`.

## Coletores

Cada coletor roda em uma thread própria. Se um coletor falhar, o status aparece no heartbeat e ele tenta de novo em 60 segundos. Os demais continuam funcionando.

| Coletor | Fonte | Eventos enviados |
| --- | --- | --- |
| `processos` | `psutil` | Processos novos com indicadores fortes (cadeia suspeita, comando codificado, execução a partir de temporário ou de pasta do usuário). Hash SHA-256 apenas para candidatos. |
| `rede` | `psutil.net_connections` | Conexões estabelecidas, portas de C2 (4444, 1337, 5555, 8443, 9001), comunicação periódica (beaconing) e pico de conexões externas. |
| `logs` | Windows: `wevtutil`. Linux: `journalctl` ou `/var/log/auth.log` | Windows: Security 4625, 4672 e 4697; System 7045; PowerShell 4104; Sysmon 1, 3, 8, 11 (extensões de ransomware) e 13. Linux: falhas de SSH e sudo. |
| `persistencia` | Registro, pastas Startup, tarefas agendadas, cron, systemd, autostart e perfis de shell | Entradas novas ou alteradas. A primeira leitura é a referência. |
| `arquivos` | `watchdog` | Alterações em massa (40 ou mais arquivos em 10 segundos), extensões de ransomware e entropia alta em arquivos de texto. |

Eventos rotineiros, como um processo comum que aparece, não são enviados como alerta. Eles alimentam apenas o inventário ao vivo, com limite de taxa.

### Permissões que afetam a cobertura

- O log Security do Windows exige execução como administrador. Sem isso, o coletor `logs` marca o canal como indisponível e segue com os outros.
- O canal Sysmon só existe se o Sysmon estiver instalado. Sem ele, o agente informa "canal ausente".
- No Linux, `journalctl` pode exigir o grupo `systemd-journal`. Sem acesso, o agente lê `auth.log` quando disponível.

## Resposta

A resposta ativa é desligada por padrão. Quando `MAHORAGA_ALLOW_RESPONSE=1`, o analista pode encerrar um processo pela interface, somente após confirmação explícita. O agente ainda confere:

- o PID, a hora de criação e o nome do processo, para não encerrar um processo reutilizado;
- que o alvo não é o próprio agente;
- que o alvo não está na lista de processos protegidos do sistema (por exemplo `csrss`, `lsass`, `wininit`, `systemd`, `launchd`).

## Testes

```powershell
.\.venv\Scripts\python.exe -m pytest agent\tests -q
.\.venv\Scripts\python.exe -m ruff check agent
```

Os testes executam processos filhos reais e validam que o payload do heartbeat é aceito pelo schema do backend.

## Limites conhecidos

- O agente não substitui um EDR. Ele observa processos, conexões, logs e arquivos com as regras descritas acima.
- Não há captura de pacotes nem inspeção de conteúdo de rede.
- O hash é calculado somente para processos candidatos, para não sobrecarregar a máquina.
- Eventos de Sysmon e do log Security dependem da configuração de auditoria do próprio Windows.
