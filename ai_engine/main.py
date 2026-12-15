"""API interna de inferência.

Sem modelo treinado, o serviço usa assinaturas ATT&CK e sinais comportamentais
calculados sobre eventos reais. Com um artefato gerado por train.py a partir de
um corpus real, a classificação estatística também participa do veredito.
"""

from contextlib import asynccontextmanager
from typing import Literal

import joblib
import numpy as np
from fastapi import FastAPI, Request
from pydantic import BaseModel

import signatures
from signatures import Verdict
from telemetry import MODEL_PATH, Batch, Event, indicators, matrices, signals


class Feature(BaseModel):
    name: str
    weight: float


class Analysis(BaseModel):
    verdict: Literal["TP", "FP"]
    probability: float
    category: str
    probabilities: dict[str, float]
    severity: str
    anomaly: float
    signals: list[str]
    features: list[Feature]
    iocs: list[str]
    narrative: str


class Results(BaseModel):
    results: list[Analysis]


def explain(row, names, coefficients) -> list[Feature]:
    # Contribuições à margem linear de TP antes da calibração sigmoidal.
    values = row.data * coefficients[row.indices]
    top = np.argsort(-np.abs(values))[:5]
    return [
        Feature(name=names[row.indices[j]], weight=round(float(values[j]), 5))
        for j in top
        if abs(values[j]) >= 0.00001
    ]


def narrative(event: Event, category: str, probability: float, notes: list[str]) -> str:
    source = {"siem": "O SIEM", "firewall": "O firewall", "endpoint": "O endpoint"}[
        event.source
    ]
    target = event.host or "ativo não identificado"
    occurrences = "1 ocorrência" if event.count == 1 else f"{event.count} ocorrências"
    certainty = 1 - probability if category == "Benign" else probability
    estimate = (
        "mais de 99,9%" if certainty > 0.999 else f"{certainty:.1%}".replace(".", ",")
    )
    if category == "Benign":
        assessment = f"Provável falso positivo ({estimate} de confiança)"
    else:
        assessment = f"Indícios de {category} ({estimate} de probabilidade de ameaça)"
    detail = (
        f" Sinais observados incluem {', '.join(n.lower() for n in notes)}."
        if notes
        else ""
    )
    return f"{source} registrou {occurrences} em {target}. {assessment}.{detail}"


def rule_analysis(event: Event, verdict: Verdict, anomaly: float | None = None):
    notes = [*verdict.reasons, *signals(event)]
    return Analysis(
        verdict="TP" if verdict.probability >= 0.5 else "FP",
        probability=verdict.probability,
        category=verdict.category,
        probabilities=verdict.distribution,
        severity=verdict.severity,
        anomaly=verdict.anomaly if anomaly is None else max(verdict.anomaly, anomaly),
        signals=notes,
        features=[
            Feature(name=name, weight=weight) for name, weight in verdict.contributions
        ],
        iocs=indicators(event),
        narrative=narrative(event, verdict.category, verdict.probability, notes),
    )


def model_analysis(events: list[Event], models: dict, rules: list[Verdict]):
    x, behavior, sev_x, names = matrices(events, models["vectorizer"])
    positives = models["calibrated"].predict_proba(x)[:, 1]
    conditional = models["attack"].predict_proba(x)
    categories = models["attack_names"]
    levels = models["severity_names"][models["severity"].predict(sev_x)]
    scores = -models["forest"].score_samples(behavior)
    # Índice de desvio normalizado contra quantis benignos, não uma probabilidade.
    anomalies = np.interp(scores, models["anchors"], [0.02, 0.17, 0.65, 0.87, 1.0])
    results = []
    for i, event in enumerate(events):
        p = float(positives[i])
        if rules[i].probability > p:
            # Uma assinatura forte prevalece sobre uma classificação estatística fraca.
            results.append(
                rule_analysis(event, rules[i], anomaly=float(anomalies[i]))
            )
            continue
        category = categories[conditional[i].argmax()] if p >= 0.5 else "Benign"
        probabilities = dict(zip(categories, p * conditional[i], strict=True))
        probabilities["Benign"] = 1 - p
        notes = [*rules[i].reasons, *signals(event)]
        results.append(
            Analysis(
                verdict="TP" if p >= 0.5 else "FP",
                probability=p,
                category=category,
                probabilities=probabilities,
                severity=levels[i],
                anomaly=float(anomalies[i]),
                signals=notes,
                features=explain(x.getrow(i), names, models["linear"].coef_[0]),
                iocs=indicators(event),
                narrative=narrative(event, category, p, notes),
            )
        )
    return results


def analyze(events: list[Event], models: dict | None = None) -> Results:
    rules = [signatures.assess(event) for event in events]
    if models is None:
        return Results(
            results=[rule_analysis(e, r) for e, r in zip(events, rules, strict=True)]
        )
    return Results(results=model_analysis(events, models, rules))


def load_models() -> dict | None:
    # Apenas artefatos gerados por train.py a partir de um corpus real.
    if not MODEL_PATH.is_file():
        return None
    return joblib.load(MODEL_PATH)


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.models = load_models()
    yield
    app.state.models = None


app = FastAPI(title="Mahoraga AI Engine", lifespan=lifespan)


@app.get("/health")
async def health(request: Request):
    models = request.app.state.models
    return {
        "status": "ok",
        "mode": "ml" if models else "rules",
        "trained_rows": models["size"] if models else 0,
    }


@app.post("/analyze")
def predict(batch: Batch, request: Request) -> Results:
    # Rota síncrona executada pelo pool de threads do FastAPI.
    return analyze(batch.events, request.app.state.models)
