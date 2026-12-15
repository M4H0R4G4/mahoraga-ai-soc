# Mahoraga AI Engine

O serviço interno recebe eventos normalizados do backend em `POST /analyze`, devolve as análises na ordem de entrada e expõe `GET /health`. O Compose mantém a porta 8001 na rede interna. A autenticação dos analistas ocorre no backend.

O motor opera em um de dois modos, informados por `GET /health` no campo `mode`:

| Modo | Quando | O que usa |
| --- | --- | --- |
| `rules` | Não há modelo treinado em `models/` | Assinaturas ATT&CK, sinais de comportamento e indicadores. É o modo padrão. |
| `ml` | Há um modelo treinado com corpus próprio | Tudo do modo `rules`, mais regressão calibrada, MLP e Isolation Forest |

O repositório não traz modelo treinado. Nenhum dado sintético é usado para treinar ou avaliar o motor.

## Treino com dados reais

O treino exige um corpus JSONL rotulado com eventos reais do ambiente. Cada linha é um objeto com três campos:

```json
{"event": {...}, "category": "Malware Execution", "severity": "Alto"}
```

- `event` segue o modelo `Event` de [main.py](main.py), com os mesmos campos enviados pelo backend.
- `category` é a classe: `Benign` para eventos legítimos ou uma das categorias de ameaça (`Brute Force`, `Malware Execution`, `Data Exfiltration`, `Lateral Movement`, `Valid Accounts`, `Network Discovery`).
- `severity` é a severidade rotulada.

Linhas inválidas são contadas e ignoradas. Para treinar:

```powershell
cd ai_engine
..\.venv\Scripts\python.exe train.py --corpus caminho\para\corpus.jsonl
```

O treino recusa corpus pequeno: exige pelo menos 300 linhas, pelo menos 30 eventos `Benign` e pelo menos 30 de cada categoria de ameaça presente. O modelo é gravado em `models/engine.joblib`. Reinicie o serviço de IA após retreinar. Carregue somente artefatos produzidos pelo próprio treino, porque `joblib` executa código ao ser carregado.

Para validar o motor sem treino:

```powershell
cd ai_engine
..\.venv\Scripts\python.exe -m pip install -r requirements.txt
..\.venv\Scripts\python.exe -m pytest -q
..\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8001
```

## Interpretação da triagem

- No modo `ml`, a regressão logística recebe TF-IDF de palavras e bigramas da ação e da mensagem, junto com atributos numéricos. O conjunto de treino fornece 60% dos eventos, 20% servem à calibração sigmoidal e à normalização de anomalias, e os 20% restantes ao teste.
- `probability` é a probabilidade calibrada de positivo verdadeiro, abreviada como P(TP). A partir de 0,5 a triagem considera o evento positivo. Para um falso positivo previsto, a confiança no veredito é 1 − P(TP).
- No modo `ml`, uma rede MLP estima a distribuição entre ameaças, condicionada a TP. Em `probabilities`, o peso de cada ameaça é multiplicado por P(TP), e a classe `Benign` recebe 1 − P(TP).
- No modo `ml`, outra MLP prediz a severidade a partir também da criticidade do ativo. O backend calcula a prioridade do incidente pelas evidências correlacionadas e pelo risco.
- `features` traz até cinco contribuições de maior magnitude. No modo `ml`, são os produtos entre atributo e coeficiente da regressão, com sinal para a margem antes da calibração. No modo `rules`, são os sinais ATT&CK acionados, com a força de cada um.
- O Isolation Forest, no modo `ml`, aprende com o comportamento dos eventos `Benign` do corpus. O backend fornece a frequência recente por host e a média histórica por janela de 15 minutos, além de indicar um novo destino ou um usuário em um novo host. O índice `anomaly` interpola os quantis de referência e varia de 0,02 a 1.
- Os sinais destacam frequência recente de pelo menos 10 ocorrências e três vezes a referência, horário incomum, novos pares, portas raras e transferências a partir de 100 MB. Sem histórico, a referência inicial é de cinco ocorrências. O turno regular vai das 06h às 21h59 no fuso `SOC_TIMEZONE`, por padrão `America/Sao_Paulo`.
- A extração de indicadores identifica até 32 IPs, domínios e hashes distintos. A narrativa usa os campos observados e os resultados da classificação. O analista deve confirmar o contexto dos indicadores e das técnicas sugeridas.

## Validação

As métricas do treino medem o desempenho no próprio corpus. Antes de adotar o motor na operação, valide em registros rotulados separados por período e origem, e ajuste os limiares e a calibração conforme os erros observados. Sem corpus rotulado suficiente, o modo `rules` é o único disponível, e a precisão dele depende das assinaturas escritas no código.
