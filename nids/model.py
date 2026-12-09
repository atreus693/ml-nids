"""Train, select an alert threshold, and score flows."""

import json
from itertools import islice
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import average_precision_score, confusion_matrix, precision_recall_curve

from nids.features import BENIGN, FEATURES, load_cic

SCHEMA_VERSION = 1


def choose_threshold(actual, scores, min_recall: float) -> float:
    precision, recall, thresholds = precision_recall_curve(actual, scores)
    eligible = np.flatnonzero(recall[:-1] >= min_recall)
    best = max(eligible, key=lambda i: (precision[i], recall[i], thresholds[i]))
    return float(thresholds[best])


def evaluate(labels, scores, categories, threshold: float) -> dict:
    actual = labels.ne(BENIGN).to_numpy()
    alerts = scores >= threshold
    tn, fp, fn, tp = confusion_matrix(actual, alerts, labels=[False, True]).ravel()
    by_category = {}
    for label, support in labels.value_counts().items():
        if label == BENIGN:
            continue
        matching = labels.eq(label).to_numpy()
        by_category[label] = {
            "flows": int(support),
            "detected": int((matching & alerts).sum()),
            "correctly_triaged": int((matching & alerts & (categories == label)).sum()),
        }
    return {
        "threshold": threshold,
        "precision": float(tp / (tp + fp)) if tp + fp else 0.0,
        "recall": float(tp / (tp + fn)),
        "false_positive_rate": float(fp / (fp + tn)),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "true_positives": int(tp),
        "true_negatives": int(tn),
        "by_category": by_category,
    }


def train(splits: dict[str, list[Path]], output: Path, min_recall: float) -> dict:
    seen = set()
    data = {}
    coverage = {}
    for split, paths in splits.items():
        resolved = [path.resolve() for path in paths]
        if len(set(resolved)) != len(resolved) or seen.intersection(resolved):
            raise ValueError("Use distinct CSV files for training, validation and test.")
        seen.update(resolved)
        table, dropped = load_cic(resolved)
        benign = table["label"].eq(BENIGN)
        if not benign.any() or benign.all():
            raise ValueError(f"{split} requires both benign and attack flows.")
        data[split] = table
        coverage[split] = {
            "flows_per_category": {
                label: int(count) for label, count in table["label"].value_counts().items()
            },
            "invalid_rows_dropped": dropped,
        }

    model = RandomForestClassifier(
        n_estimators=160,
        max_depth=16,
        min_samples_leaf=5,
        class_weight="balanced_subsample",
        random_state=42,
        n_jobs=-1,
    )
    model.fit(data["train"].loc[:, list(FEATURES)], data["train"]["label"])
    benign_index = model.classes_.tolist().index(BENIGN)
    validation = data["validation"]
    val_scores = 1 - model.predict_proba(validation.loc[:, list(FEATURES)])[:, benign_index]
    threshold = choose_threshold(validation["label"].ne(BENIGN), val_scores, min_recall)

    test = data["test"]
    probabilities = model.predict_proba(test.loc[:, list(FEATURES)])
    test_scores = 1 - probabilities[:, benign_index]
    categories = best_attack_category(model, probabilities, benign_index)
    report = {
        "splits": coverage,
        "min_validation_recall": min_recall,
        "validation_recall_at_threshold": float(
            (val_scores[validation["label"].ne(BENIGN)] >= threshold).mean()
        ),
        "test_average_precision": float(average_precision_score(test["label"].ne(BENIGN), test_scores)),
        "baseline_test": evaluate(test["label"], test_scores, categories, 0.5),
        "tuned_test": evaluate(test["label"], test_scores, categories, threshold),
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {"model": model, "threshold": threshold, "schema_version": SCHEMA_VERSION},
        output,
    )
    return report


def best_attack_category(model, probabilities, benign_index: int):
    attack_indices = np.flatnonzero(np.arange(len(model.classes_)) != benign_index)
    return model.classes_[attack_indices[probabilities[:, attack_indices].argmax(axis=1)]]


def scan(flows, artifact: Path, explain_top: int):
    bundle = joblib.load(artifact)
    model = bundle["model"]
    if bundle.get("schema_version") != SCHEMA_VERSION or tuple(model.feature_names_in_) != FEATURES:
        raise ValueError("This model uses a different feature schema. Train a new model.")
    threshold = bundle["threshold"]
    benign_index = model.classes_.tolist().index(BENIGN)
    explainer = None
    while batch := list(islice(flows, 512)):
        matrix = pd.DataFrame([flow.features() for flow in batch], columns=FEATURES)
        probabilities = model.predict_proba(matrix)
        scores = 1 - probabilities[:, benign_index]
        flagged = np.flatnonzero(scores >= threshold)
        if not len(flagged):
            continue
        categories = best_attack_category(model, probabilities[flagged], benign_index)
        if explain_top:
            if explainer is None:
                from shap import TreeExplainer

                explainer = TreeExplainer(model)
            # Attack score is the complement of the benign class probability.
            contributions = -explainer.shap_values(matrix.iloc[flagged])[:, :, benign_index]
        for offset, position in enumerate(flagged):
            flow = batch[position]
            alert = {
                "start_unix_us": flow.first_us,
                "end_unix_us": flow.last_us,
                "source": {"ip": flow.source[0], "port": flow.source[1]},
                "destination": {"ip": flow.destination[0], "port": flow.destination[1]},
                "protocol": flow.protocol,
                "attack_score": float(scores[position]),
                "threshold": threshold,
                "predicted_category": str(categories[offset]),
            }
            if explain_top:
                impacts = contributions[offset]
                indices = np.argsort(-np.abs(impacts), kind="stable")[:explain_top]
                alert["shap_attack_baseline"] = float(1 - explainer.expected_value[benign_index])
                alert["shap_contributions"] = [
                    {
                        "feature": FEATURES[i],
                        "value": int(matrix.iat[position, i]),
                        "attack_score_impact": float(impacts[i]),
                    }
                    for i in indices
                ]
            yield json.dumps(alert, allow_nan=False)
