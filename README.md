# Mahoraga AI SOC

Plataforma local de monitoramento de endpoint e triagem de segurança. Um agente nativo instalado na máquina envia processos, conexões, logs do sistema, persistência e alterações de arquivos. O backend normaliza esses eventos, o motor de IA os classifica, a correlação agrupa os alertas em incidentes e a interface permite investigar e gerar relatórios.

O sistema não gera nem exibe dados sintéticos. Sem agente conectado, a telemetria aparece como offline e as listas ficam vazias.

[Modelos e treinamento](ai_engine/README.md) · [Agente nativo](agent/README.md) · [Referência da API](CONTRACT.md)

## Início rápido com Docker

Requer Docker com Compose v2 e Python 3.11 ou mais recente para gerar as credenciais. Execute os comandos na raiz do projeto, em PowerShell.

**1. Apague o volume do laboratório anterior.** Se você já subiu uma versão com dados de demonstração, o volume do PostgreSQL ainda guarda esses dados. Execute você mesmo:

```powershell
docker compose down -v
```

**2. Gere ou complete as credenciais.** O script cria o `.env` se ele não existir. Se existir, acrescenta apenas os segredos que faltam, como o `AGENT_TOKEN`, e não altera os valores definidos. Nenhum valor é exibido.

```powershell
python docker/init_env.py
```

Se o `.env` tiver as linhas `SIMULATOR_TOKEN`, `SIMULATOR_HEC_TOKEN`, `SEED_DEMO` ou `DEMO_ACCESS`, elas não são mais usadas e podem ser removidas.

**3. Suba os serviços.**

```powershell
docker compose up --build
```

Abra **[http://127.0.0.1:8080](http://127.0.0.1:8080)** e entre com `admin` ou `analyst`. As senhas estão no `.env` (`ADMIN_PASSWORD` e `ANALYST_PASSWORD`). A porta 8080 é a única publicada no host, e só em `127.0.0.1`. Altere `FRONTEND_PORT` no `.env` se ela estiver ocupada.

O Compose sobe quatro serviços: `postgres`, `ai-engine`, `backend` e `frontend`. O backend aplica as migrações do Alembic na inicialização. O Nginx encaminha `/api` e o WebSocket `/ws/telemetry` ao backend.

Para encerrar sem apagar os dados, use `docker compose down`.

## Monitorar este computador

Com a pilha no ar, abra outro terminal PowerShell na raiz do projeto:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r agent\requirements.txt
.\.venv\Scripts\python.exe agent\mahoraga_agent.py
```

O agente usa `http://127.0.0.1:8080` por padrão, que é a porta do Compose, e lê o `AGENT_TOKEN` do `.env`. Ao conectar, o host aparece na barra superior como **ONLINE**, com nome, sistema, endereço IP, CPU, memória e contagens de processos e conexões.

Para validar a configuração e os coletores sem enviar nada, use `agent\mahoraga_agent.py --check`. Os detalhes de configuração, permissões e limites estão em [agent/README.md](agent/README.md).

Algumas fontes exigem privilégios elevados. O log de segurança do Windows só é lido como administrador. Sem isso, o agente informa o canal como indisponível e continua com os demais coletores. Sysmon é opcional e aparece como canal ausente quando não está instalado.

## Perfis de acesso

| Usuário | Credencial no `.env` | Permissões |
| --- | --- | --- |
| `analyst` | `ANALYST_PASSWORD` | Consultar telemetria ao vivo, importar arquivos, investigar, alterar estados, gerar e exportar relatórios, pedir o encerramento de um processo |
| `admin` | `ADMIN_PASSWORD` | Todas as anteriores, consultar o Splunk e encaminhar um registro ao HEC |

Não existe acesso sem senha. Para trocar de perfil, abra **Minha conta** no rodapé do menu lateral, selecione **Sair da conta** e entre com o outro usuário.

## Roteiro de investigação

1. A barra superior mostra o estado do host (ONLINE ou OFFLINE), com nome, sistema, endereço IP, CPU, memória e contagens. A página **Telemetria ao vivo**, no grupo **Monitoramento**, lista os processos em execução com linha de comando completa, as conexões externas e o feed de eventos recebidos. Processos com indicadores de risco aparecem marcados.
2. Selecione um processo para abrir a investigação. Ela mostra a justificativa da classificação, a árvore PPID para PID, o SHA-256 quando o agente o calculou, a linha de comando completa, as conexões do processo e os eventos recentes. O botão **Exportar dossiê (JSON)** gera o registro completo para anexar ao caso.
3. Em **Alertas**, selecione uma linha para ver campos normalizados, confiança, probabilidades, indicadores, fatores da decisão e desvio comportamental.
4. Clique em uma técnica de **MITRE ATT&CK** para ver as evidências. A investigação do incidente reúne a linha do tempo, os ativos e as recomendações. O analista pode marcá-lo como em investigação ou resolvido.
5. Use **Gerar relatório**. O relatório guarda uma cópia do estado do incidente na emissão. Em **Relatórios**, baixe o PDF, o Markdown ou o JSON.

### Encerramento de processo

O encerramento é uma ação de resposta e não ocorre sem confirmação. Ele só fica disponível quando o agente permite resposta (`MAHORAGA_ALLOW_RESPONSE=1`), o host está online e o analista marca a confirmação na investigação do processo. O agente ainda verifica o PID, a hora de criação e o nome do processo, recusa o próprio processo e os processos protegidos do sistema. A resposta fica desativada por padrão.

## Arquitetura

```text
Agente nativo (Windows / Linux)
  processos · conexões · logs · persistência · arquivos
        ↓ POST /api/v1/ingest/live (token do agente, lotes de até 500 eventos)
        ↓ heartbeat a cada 10 s (comandos pendentes voltam na resposta)
FastAPI · validação, deduplicação, histórico e enriquecimento local
        ↓ HTTP em lote                         ↓ WebSocket /ws/telemetry
Mahoraga AI Engine                     React · telemetria ao vivo e investigação
(TF-IDF, regressão calibrada, MLP,            ↑ upload de JSON, CSV e Syslog
 Isolation Forest, regras ATT&CK)             │
        ↓                                     │
FastAPI · MITRE ATT&CK, risco, correlação e relatórios
        ↓ transação
PostgreSQL · SQLAlchemy + Alembic
```

| Diretório | Responsabilidade |
| --- | --- |
| `agent/` | Agente nativo, coletores, transporte e resposta. Veja o [README do agente](agent/README.md) |
| `backend/app/` | API FastAPI, JWT e perfis, ingestão, telemetria ao vivo, conector Splunk, correlação e relatórios |
| `backend/migrations/` | Esquema versionado pelo Alembic |
| `ai_engine/` | Classificação, indicadores, explicações e narrativa estruturada |
| `frontend/` | React, TypeScript, Tailwind, Vite, Recharts, Nginx e Playwright |
| `docker/` | Gerador de credenciais do `.env` |
| `scripts/` | Execução sem Docker, teste de fumaça com o agente real |
| `backend/tests/fixtures/` | Arquivos de exemplo usados pelos testes de ingestão |

## Telemetria e ingestão

- O agente envia eventos em lotes de até 500. Campos de texto são limitados antes do envio. Um evento fora do formato rejeita o lote inteiro, por isso o agente corrige os tamanhos antes de enviar.
- Eventos de prioridade `routine` aparecem ao vivo sem gerar alerta. Eventos `candidate` seguem para o motor de IA e para a correlação.
- O host é identificado pelo registro do agente no backend, não pelo conteúdo do evento.
- O upload de arquivos aceita UTF-8 até 5 MiB e 500 registros: JSON como objeto, lista, JSONL ou envelope de eventos, CSV com cabeçalho e Syslog RFC 3164 ou 5424. O parser reconhece campos aninhados e aliases como `_raw`, `_time`, `ComputerName`, `TargetUserName` e `source.ip`.
- O horário é convertido para UTC. Sem fuso, presume-se UTC. Sem horário, usa-se o momento de recepção.
- Cada registro gera uma impressão SHA-256 antes do enriquecimento. Eventos idênticos são deduplicados, mesmo em envios posteriores.
- O enriquecimento é local e identifica redes internas. Não há consultas de reputação ou geolocalização a serviços de terceiros.
- Se a validação ou a IA falhar, o lote inteiro é revertido. Os assinantes recebem uma atualização somente depois da gravação.

### Interpretação dos resultados

**Logs ingeridos** soma o campo `count`. **Alertas gerados** conta registros que passaram pela IA, incluindo os falsos positivos previstos. **FP filtrados** é a fração classificada como falso positivo e excluída da fila de incidentes. É uma estimativa de filtragem, não uma medida de precisão. Para medir precisão, são necessários rótulos revisados por analistas.

O modelo calcula P(TP) calibrada. A partir de 0,5, o registro é candidato a incidente. Sem um modelo treinado, o motor usa assinaturas ATT&CK e sinais de comportamento. Com um modelo treinado a partir de um corpus próprio, usa também a regressão calibrada, a MLP e o Isolation Forest. A frequência recente de cada host usa 15 minutos, e a média histórica considera os sete dias anteriores. O fuso para o turno é `SOC_TIMEZONE`.

O backend associa cada positivo à cadeia aberta mais próxima que compartilhe host, IP de origem ou usuário em uma janela de até 30 minutos. A técnica segue [MITRE ATT&CK Enterprise](https://attack.mitre.org/techniques/enterprise/). Para PowerShell, a técnica é `T1059.001`. Os demais interpretadores de script usam `T1059`. A relação entre categorias, técnicas e recomendações está em [correlation.py](backend/app/correlation.py). Os pesos são parâmetros locais.

```text
risco = arredondar(40 × P(TP) + 20 × anomalia + 20 × criticidade / 5 + 20 × peso da técnica)
```

O risco do incidente é o maior entre os alertas associados. A prioridade é baixa de 0 a 39, média de 40 a 64, alta de 65 a 84 e crítica de 85 a 100. As técnicas e os indicadores precisam de confirmação. Valide a classificação e os limiares em registros rotulados do próprio ambiente antes de tomar decisões operacionais.

## Splunk (opcional)

A integração com o Splunk é opcional e desativada por padrão. Sem URL e tokens no `.env`, o painel informa **Desconectado** e as rotas de consulta e envio retornam erro. Para conectar um Splunk autorizado, adicione ao `.env`:

```dotenv
SPLUNK_URL=https://splunk.exemplo.local:8089
SPLUNK_HEC_URL=https://coletor.exemplo.local:8088/services/collector/event
SPLUNK_VERIFY_TLS=true
SPLUNK_TOKEN=SUBSTITUA_PELO_TOKEN_DE_BUSCA
SPLUNK_HEC_TOKEN=SUBSTITUA_PELO_TOKEN_HEC
```

Use tokens distintos para busca e HEC. A consulta aceita `search index=...`, filtros opcionais de `sourcetype`, `host` e `earliest` e um único `head` de 1 a 500. A busca é feita pelo administrador. Em um alerta, **Enviar ao Splunk HEC** encaminha o registro normalizado após confirmação. A API envia a consulta a `/services/search/v2/jobs/export` com autenticação Bearer.

Consulte a [referência de busca do Splunk](https://help.splunk.com/en/splunk-enterprise/rest-api-reference/10.2/search-endpoints/search-endpoint-descriptions) e o [formato de eventos HEC](https://help.splunk.com/en/data-management/collect-http-event-data/use-hec-in-splunk-enterprise/format-events-for-http-event-collector).

## Desenvolvimento sem Docker

Requer Python 3.11 a 3.13 e Node.js 22. Na raiz do projeto, em PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend/requirements-dev.txt -r ai_engine/requirements.txt -r agent/requirements.txt
npm.cmd ci --prefix frontend
if (!(Test-Path .env)) { .\.venv\Scripts\python.exe docker/init_env.py }
.\.venv\Scripts\python.exe scripts/dev.py
```

Se o `.env` já existir sem `AGENT_TOKEN`, rode `python docker/init_env.py` antes do `dev.py`. Acesse [http://127.0.0.1:5173](http://127.0.0.1:5173). O script inicia o motor, a API e a interface, todos em loopback. Sem `DATABASE_URL` no ambiente, usa `backend/mahoraga-dev.db` em SQLite. Para PostgreSQL, defina `DATABASE_URL` com `postgresql+asyncpg://` antes de executar o script.

Com o `dev.py`, o agente aponta para a interface de desenvolvimento:

```powershell
$env:MAHORAGA_URL = "http://127.0.0.1:5173"
.\.venv\Scripts\python.exe agent\mahoraga_agent.py
```

Use `--port-offset` no `dev.py` para deslocar as portas quando alguma já estiver em uso.

## Testes e verificação

Execute na raiz com o ambiente virtual ativo e as dependências instaladas:

```powershell
.\.venv\Scripts\python.exe -m pytest backend -q
.\.venv\Scripts\python.exe -m pytest ai_engine -q
.\.venv\Scripts\python.exe -m pytest agent\tests -q
.\.venv\Scripts\python.exe -m ruff check backend ai_engine agent docker scripts
npm.cmd run build --prefix frontend
```

O teste de fumaça exige a pilha em execução (Compose ou `dev.py`) e o `AGENT_TOKEN`. Ele inicia o agente nativo deste computador, aguarda o host aparecer online com processos reais e confere a recusa de ingestão sem token. Não cria alertas nem incidentes:

```powershell
.\.venv\Scripts\python.exe scripts\smoke.py --base-url http://127.0.0.1:8080
```

Para os testes de interface, defina a URL da pilha e as credenciais de teste. A suíte não cria dados:

```powershell
cd frontend
npx playwright install chromium
$env:E2E_BASE_URL = "http://127.0.0.1:8080"
$env:E2E_USER = "admin"
$env:E2E_PASSWORD = "<ADMIN_PASSWORD do .env>"
npm run test:e2e
```

O workflow manual [Verificar laboratório](.github/workflows/verify.yml) executa os testes Python, sobe a pilha pelo Compose, roda a interface e o teste de fumaça com o agente em um ambiente temporário do GitHub Actions. Ele só é acionado manualmente.

## Operação e segurança

- O JWT expira em uma hora. A interface o guarda na sessão da aba e o envia ao WebSocket como primeira mensagem, nunca na URL.
- A ingestão do agente exige `AGENT_TOKEN` com pelo menos 32 bytes. Sem ele, as rotas do agente respondem 503. Use o mesmo valor no backend e no agente.
- A API usa Argon2 para senhas, limitação de tentativas de login, validação Pydantic, ORM parametrizado e tratamento de caracteres de controle. Os relatórios escapam texto externo.
- Credenciais, bancos locais, artefatos de treino e a pasta de estado do agente ficam fora do repositório pelo `.gitignore`. Não carregue modelos `joblib` de origem desconhecida.
- O Compose foi projetado para uma instância de API com um worker. A serialização de gravações e a distribuição de eventos usam o processo local. Antes de escalar horizontalmente, mova essa coordenação para uma infraestrutura compartilhada.
- Para usar o sistema fora do computador local, planeje TLS de entrada, identidade individual dos analistas, auditoria, rotação de segredos e retenção dos dados. Um agente em outra máquina precisa de conexão protegida com o backend.

## Limites conhecidos

- O agente complementa, mas não substitui um EDR. Ele não captura pacotes nem inspeciona o conteúdo das conexões.
- A cobertura de logs depende da configuração de auditoria do sistema e das permissões do agente.
- Os limiares e os pesos de risco são parâmetros locais e precisam de validação no ambiente real.
