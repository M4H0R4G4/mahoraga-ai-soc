# API do Mahoraga AI SOC

Use `/api` como prefixo na mesma origem da interface. O Nginx do Compose encaminha as requisições para `backend:8000`. Na execução com `scripts/dev.py`, a especificação interativa do FastAPI também está disponível em [127.0.0.1:8000/docs](http://127.0.0.1:8000/docs). Com o `dev.py` em portas deslocadas, use a porta correspondente.

## Sessão

Envie `Content-Type: application/json` ao fazer login. O corpo contém `username` e `password`. A resposta contém `access_token`, `username` e `role`. Nas rotas protegidas use `Authorization: Bearer <access_token>`. O cliente usa `fetch` para o stream para não colocar o JWT na URL.

Não há login sem senha. A conta inicial é definida por `ADMIN_PASSWORD` e `ANALYST_PASSWORD` no `.env`.

| Método e caminho | Perfil | Dados ou resultado |
| --- | --- | --- |
| `GET /health` | Público | Verifica o acesso ao banco |
| `POST /auth/login` | Público | Emite JWT por uma hora |
| `GET /overview` | Analista ou admin | Alertas recentes, incidentes, relatórios, totais, estado dos serviços, `agents` (resumo de cada host) e `agent_ingest` (verdadeiro quando `AGENT_TOKEN` está definido) |
| `GET /alerts?before_id=123` | Analista ou admin | Até 2.000 alertas anteriores ao cursor na ordem de horário e ID. Sem cursor retorna a primeira página |
| `GET /stream` | Analista ou admin | SSE com `ready`, `update` e comentários de manutenção a cada 15 s. Recarregue a visão após `update` ou reconexão |
| `POST /ingest/upload` | Analista ou admin | `multipart/form-data` com `file` e `source` opcional entre `auto`, `siem`, `endpoint` e `firewall`. Aceita apenas arquivos enviados pelo analista |
| `POST /splunk/pull` | Admin | `{"query":"search index=main earliest=-24h \| head 100"}`. Retorna 502 se o Splunk não estiver configurado ou inacessível |
| `POST /splunk/hec` | Admin | `{"alert_id":123}` envia ao HEC o registro normalizado associado ao alerta |
| `GET /incidents/{id}` | Analista ou admin | Incidente com todos os alertas em ordem cronológica |
| `PATCH /incidents/{id}` | Analista ou admin | `{"status":"investigating"}` aceita também `open` e `resolved` |
| `POST /incidents/{id}/reports` | Analista ou admin | Salva um relatório e retorna os metadados |
| `GET /reports/{id}?format=json` | Analista ou admin | JSON por padrão. Os valores `md` e `pdf` retornam arquivos |

Em erros, confira `detail` no JSON. Os principais códigos são 401 para sessão inválida, 403 para permissão insuficiente, 404 para item ausente, 409 para ação incompatível com o estado do host, 413 para tamanho incompatível, 422 para dados inválidos, 429 para excesso de tentativas de login, 502 para erro de conexão com o Splunk e 503 para indisponibilidade do motor ou da ingestão do agente.

## Agentes e telemetria ao vivo

O agente nativo (`agent/mahoraga_agent.py`) envia dados reais do host. As rotas abaixo aceitam somente o token do agente, exceto as de consulta, que usam a sessão do analista.

| Método e caminho | Autenticação | Função |
| --- | --- | --- |
| `POST /v1/ingest/live` | `Authorization: Bearer <AGENT_TOKEN>` | Recebe `{"agent_id":"...","events":[...]}` com até 500 eventos. Um evento inválido rejeita o lote inteiro com 422 |
| `POST /v1/agent/heartbeat` | Token do agente | Recebe hostname, SO, IP, CPU, memória, contagens, status dos coletores, processos e conexões. Responde com `commands` pendentes e o `summary` |
| `POST /v1/agent/commands/{id}/result` | Token do agente | `{"agent_id":"...","status":"done"` ou `"failed","message":"..."}` (mensagem até 512 caracteres) |
| `GET /v1/agents` | Analista ou admin | `{"agents":[summary]}` |
| `GET /v1/agents/{id}` | Analista ou admin | Resumo, processos e conexões do último heartbeat, e até 20 comandos recentes |
| `POST /v1/agents/{id}/commands` | Analista ou admin | Pede `terminate_process` (veja abaixo). Retorna 409 se a resposta estiver desativada no agente ou se o host estiver offline |

Sem `AGENT_TOKEN` no backend, as rotas do agente respondem 503. Um token incorreto recebe 401.

O resumo do agente contém `id`, `hostname`, `os`, `ip`, `version`, `online`, `first_seen`, `last_seen`, `criticality`, `response_enabled`, `cpu_percent`, `memory_percent`, `process_count`, `socket_count` e `collectors`. Um host está online quando o último heartbeat chegou nos últimos 45 segundos.

Para encerrar um processo, envie:

```json
{"action":"terminate_process","pid":4242,"create_time":1718030400.123,"process":"exemplo.exe","confirm":true}
```

`confirm` precisa ser verdadeiro. O agente só encerra o processo se o PID, a hora de criação e o nome coincidirem, e nunca encerra o próprio agente nem processos protegidos do sistema.

### Evento ao vivo

Cada evento enviado pelo agente tem `timestamp`, `source` (`endpoint`), `host`, `event_type`, `message`, `criticality` e os campos do tipo. Os tipos aceitos são `process_create`, `network_connection`, `logon_failure`, `logon_success`, `privilege_assignment`, `service_install`, `script_block`, `persistence_change`, `scheduled_task_change`, `account_change`, `sudo_command`, `file_burst`, `file_entropy`, `sysmon_process`, `sysmon_network`, `sysmon_registry`, `sysmon_remote_thread`, `sysmon_file` e `os_event`. Os indicadores (`indicators`) pertencem ao conjunto de 23 nomes de `ai_engine/telemetry.py`.

Eventos de prioridade `routine` são exibidos ao vivo, sem gerar alerta. Eventos `candidate` seguem para o motor de IA e para a correlação.

### WebSocket `/ws/telemetry`

Abra a conexão e envie como primeira mensagem `{"token":"<access_token>"}`. Sem token válido ou com a sessão expirada, o servidor fecha com o código 4401. Depois da autenticação, o servidor envia:

| Tipo | Conteúdo |
| --- | --- |
| `ready` | Usuário autenticado |
| `hosts` | Lista de agentes (resumo) |
| `host` | Resumo de um agente atualizado |
| `telemetry` | Lote de eventos recebidos |
| `command` | Comando criado ou concluído |
| `ping` | Mantém a conexão ativa |

O nginx encaminha `/ws/telemetry` com `Upgrade` e tempo de leitura de uma hora.

## Ingestão

Exemplo de uma linha normalizada, antes do enriquecimento histórico.

```json
{
  "timestamp": "2026-06-10T13:00:00+00:00",
  "source": "siem",
  "host": "vpn-gw-01",
  "user": "usuario.exemplo",
  "src_ip": "203.0.113.42",
  "dst_ip": "10.0.0.10",
  "port": 443,
  "bytes": 2300,
  "action": "failure",
  "message": "Repeated failed login authentication failure",
  "criticality": 4,
  "geo": "",
  "reputation": "Desconhecida",
  "count": 18
}
```

`count` indica ocorrências agregadas e deve ser positivo. `criticality` representa a criticidade do ativo de 1 a 5. Campos ausentes podem ser preenchidos pela normalização. O enriquecimento local identifica redes internas. Não há consulta de reputação ou geolocalização a serviços de terceiros. A camada de histórico acrescenta `recent_count`, `baseline_count`, `unusual_peer` e `unusual_user`.

O upload e a consulta SPL retornam um resumo. `received` conta as entradas do lote, `inserted` os novos registros, `duplicates` as repetições e `incidents` os incidentes distintos criados ou atualizados.

```json
{"received":3,"inserted":2,"duplicates":1,"incidents":1}
```

## Motor de IA

A API interna em `ai-engine:8001` recebe `POST /analyze` no formato `{"events":[...]}` e devolve `{"results":[...]}` na ordem de entrada. `GET /health` informa o modo de operação: `ml` quando há um modelo treinado com corpus próprio, ou `rules` quando não há. Os artefatos residem apenas no serviço de IA.

| Campo em cada resultado | Interpretação |
| --- | --- |
| `verdict` e `probability` | TP ou FP e probabilidade de TP entre 0 e 1 |
| `category` e `probabilities` | Classe prevista e distribuição por classe, incluindo `Benign` |
| `severity` | Severidade prevista |
| `anomaly` e `signals` | Índice de desvio de 0 a 1 e sinais de comportamento |
| `features` | Lista de atributos com `name` e `weight`, até cinco. No modo `ml` são as contribuições do classificador. No modo `rules` são os sinais ATT&CK acionados, com a força de cada um. Vazia quando nenhum sinal foi acionado |
| `iocs` e `narrative` | Indicadores candidatos e descrição técnica baseada no evento |

## Visão e relatórios

Cada alerta traz `id`, `incident_id` (pode ser nulo), `event`, `analysis`, `risk`, `technique`, `technique_name` e `tactic`. Para eventos PowerShell classificados como execução de script, a técnica é `T1059.001`. Outros scripts usam `T1059`. O total da API vem em `total_logs`, `total_fp` e `total_alerts`. Os campos `periods["1"]`, `periods["6"]`, `periods["24"]`, `periods["168"]` e `periods["0"]` trazem `logs`, `fp` e `alerts` para as janelas em horas. Zero representa todo o histórico.

O incidente inclui `id`, `title`, `status`, `risk`, `host`, `first_seen`, `last_seen`, `alert_count` e `recommendations`. O relatório inclui `id`, `incident_id`, `title` e `created_at`. A versão detalhada contém ainda `summary`, `timeline` (entradas com `timestamp` e `message`), `techniques`, `iocs` e `recommendations`.
