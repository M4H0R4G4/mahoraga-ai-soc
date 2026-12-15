"""Treina os modelos estatísticos a partir de um corpus real rotulado.

Não há gerador de eventos. O corpus é um JSONL em que cada linha contém
`event` (evento normalizado, como enviado ao motor), `category` e `severity`.
Esses rótulos vêm das assinaturas aplicadas a eventos reais, ou de revisão
manual. Sem volume mínimo de cada classe, o treino recusa-se a gerar artefato
e o motor continua no modo de assinaturas.

Exemplo: python train.py --corpus data/corpus.jsonl
"""

import argparse
import json
from pathlib import Path

import joblib
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.frozen import FrozenEstimator
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, brier_score_loss
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import LabelEncoder
from threadpoolctl import threadpool_limits

from telemetry import MODEL_PATH, Event, matrices

SEED = 2701
MIN_ROWS = 300
MIN_PER_CLASS = 30


def read_corpus(path: Path):
    events, categories, severities, skipped = [], [], [], 0
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                event = Event.model_validate(row["event"])
                category, severity = str(row["category"]), str(row["severity"])
            except (KeyError, TypeError, ValueError):
                skipped += 1
                continue
            events.append(event)
            categories.append(category)
            severities.append(severity)
    return events, categories, severities, skipped


def neural_net():
    return MLPClassifier(
        hidden_layer_sizes=(48, 20),
        alpha=0.003,
        learning_rate_init=0.005,
        early_stopping=True,
        n_iter_no_change=12,
        max_iter=120,
        random_state=SEED,
    )


def split(indices, labels, test_size):
    counts = np.unique(labels, return_counts=True)[1]
    stratify = labels if counts.min() >= 4 else None
    return train_test_split(
        indices, test_size=test_size, stratify=stratify, random_state=SEED
    )


def check_corpus(categories: np.ndarray):
    tp = categories != "Benign"
    benign = int((~tp).sum())
    if len(categories) < MIN_ROWS:
        raise SystemExit(f"Corpus com {len(categories)} linhas. Use ao menos {MIN_ROWS}.")
    if benign < MIN_PER_CLASS:
        raise SystemExit(f"Faltam eventos benignos reais. Use ao menos {MIN_PER_CLASS}.")
    _, counts = np.unique(categories[tp], return_counts=True)
    if len(counts) < 2 or counts.min() < MIN_PER_CLASS:
        raise SystemExit(
            "O corpus precisa de pelo menos duas categorias de ameaça, "
            f"com {MIN_PER_CLASS} eventos cada."
        )


def train(events, categories, severities, output: Path = MODEL_PATH):
    categories = np.array(categories)
    severities = np.array(severities)
    check_corpus(categories)
    size = len(events)
    tp = categories != "Benign"
    attacks = LabelEncoder().fit(categories[tp])
    levels = LabelEncoder().fit(severities)
    # 60% treino, 20% calibração, 20% teste. O vocabulário vem só do treino.
    fit, holdout = split(np.arange(size), categories, test_size=0.4)
    cal, test = split(holdout, categories[holdout], test_size=0.5)
    vectorizer = TfidfVectorizer(
        lowercase=True,
        strip_accents="unicode",
        token_pattern=r"\b[a-zA-Z][a-zA-Z0-9_]{1,39}\b|\b\d{4}\b",
        ngram_range=(1, 2),
        min_df=4,
        max_features=2500,
        sublinear_tf=True,
    )
    train_x, behavior, sev_x, _ = matrices(
        [events[i] for i in fit], vectorizer, fit=True
    )
    cal_x, cal_behavior, _, _ = matrices([events[i] for i in cal], vectorizer)
    test_x, _, test_sev_x, _ = matrices([events[i] for i in test], vectorizer)
    with threadpool_limits(limits=1):
        linear = LogisticRegression(C=2, random_state=SEED).fit(train_x, tp[fit])
        calibrated = CalibratedClassifierCV(FrozenEstimator(linear), method="sigmoid")
        calibrated.fit(cal_x, tp[cal])
        attack = neural_net().fit(
            train_x[tp[fit]], attacks.transform(categories[fit][tp[fit]])
        )
        severity = neural_net().fit(sev_x, levels.transform(severities[fit]))
        forest = IsolationForest(n_estimators=128, random_state=SEED)
        forest.fit(behavior[~tp[fit]])
        deviations = -forest.score_samples(cal_behavior[~tp[cal]])
        anchors = np.quantile(deviations, [0, 0.5, 0.95, 0.99, 1])
        probabilities = calibrated.predict_proba(test_x)[:, 1]
        metrics = {
            "brier_tp": brier_score_loss(tp[test], probabilities),
            "accuracy_tp": accuracy_score(tp[test], probabilities >= 0.5),
            "accuracy_attack_given_tp": accuracy_score(
                attacks.transform(categories[test][tp[test]]),
                attack.predict(test_x[tp[test]]),
            ),
            "accuracy_severity": accuracy_score(
                levels.transform(severities[test]), severity.predict(test_sev_x)
            ),
        }

    bundle = {
        "vectorizer": vectorizer,
        "linear": linear,
        "calibrated": calibrated,
        "attack": attack,
        "severity": severity,
        "forest": forest,
        "anchors": anchors,
        "attack_names": attacks.classes_,
        "severity_names": levels.classes_,
        "validation_metrics": metrics,
        "size": size,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, output, compress=3)
    print(f"{size} eventos reais. Métricas de teste: {json.dumps(metrics)}")
    return bundle


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--corpus", type=Path, required=True, help="JSONL de eventos reais rotulados"
    )
    parser.add_argument("--output", type=Path, default=MODEL_PATH)
    args = parser.parse_args()
    events, categories, severities, skipped = read_corpus(args.corpus)
    if skipped:
        print(f"{skipped} linhas ignoradas por formato inválido.")
    train(events, categories, severities, args.output)
