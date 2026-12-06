"""Transparent demo classifier and SHAP explanation for FileShield."""
from __future__ import annotations

import csv
from itertools import product
from pathlib import Path

FEATURES = ["entropy", "has_extension_mismatch", "double_extension", "pdf_active_markers", "has_vba", "has_yara_match", "archive_points"]
FEATURE_LABELS = {
    "entropy": "High byte entropy",
    "has_extension_mismatch": "Filename/content mismatch",
    "double_extension": "Document-like double extension",
    "pdf_active_markers": "PDF active-content markers",
    "has_vba": "Office VBA project",
    "has_yara_match": "YARA rule match",
    "archive_points": "Findings inside ZIP archive",
}


def _synthetic_rows() -> list[dict[str, object]]:
    """Create an illustrative dataset from combinations of known indicators.

    Labels are assigned by the same transparent scoring rubric. These rows are
    only for demonstrating the ML/SHAP pipeline, not measuring malware accuracy.
    """
    rows = []
    for values in product((0, 1), repeat=len(FEATURES)):
        entropy, mismatch, double_extension, pdf_active, has_vba, yara_match, archive_warning = values
        row = {
            "entropy": 7.5 if entropy else 5.5,
            "has_extension_mismatch": mismatch,
            "double_extension": double_extension,
            "pdf_active_markers": pdf_active,
            "has_vba": has_vba,
            "has_yara_match": yara_match,
            "archive_points": 20 * archive_warning,
        }
        points = (15 * entropy + 25 * mismatch + 35 * double_extension +
                  20 * pdf_active + 20 * has_vba + 20 * yara_match + 20 * archive_warning)
        row["label"] = "suspicious" if points >= 20 else "clean"
        rows.append(row)
    return rows


def _load_rows(dataset_path: str) -> tuple[list[dict[str, object]], str]:
    path = Path(__file__).parent / dataset_path
    if not path.exists():
        return _synthetic_rows(), "Built-in synthetic demo examples (not a real malware dataset)."
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    if len(rows) < 30 or any("label" not in row for row in rows):
        raise ValueError("Need at least 30 labelled examples in data/ml_training.csv.")
    labels = {str(row.get("label", "")).strip().lower() for row in rows}
    if not {"clean", "suspicious"}.issubset(labels):
        raise ValueError("Dataset labels must include both clean and suspicious.")
    return rows, "User-supplied labelled examples at data/ml_training.csv."


def explain_with_shap(feature_values: dict, dataset_path: str = "data/ml_training.csv") -> dict:
    """Train a small RF and explain its suspicious probability with SHAP.

    When no validated user dataset exists, a synthetic demo dataset keeps the
    feature usable while the report clearly warns that it is not validated.
    """
    try:
        import numpy as np
        import shap
        from sklearn.ensemble import RandomForestClassifier
    except ImportError:
        return {"status": "unavailable", "message": "Install SHAP and scikit-learn from requirements.txt."}

    try:
        rows, source = _load_rows(dataset_path)
        x = np.asarray([[float(row[name]) for name in FEATURES] for row in rows], dtype=float)
        y = np.asarray([str(row["label"]).strip().lower() for row in rows])
        if not np.isfinite(x).all():
            raise ValueError("Dataset features must be numeric and finite.")
        if np.any((x[:, 0] < 0) | (x[:, 0] > 8)):
            raise ValueError("Entropy values must be between 0 and 8.")
        if np.any((x[:, 1:6] != 0) & (x[:, 1:6] != 1)):
            raise ValueError("Indicator columns must contain only 0 or 1.")
        if np.any((x[:, 6] < 0) | (x[:, 6] > 100)):
            raise ValueError("Archive points must be between 0 and 100.")

        model = RandomForestClassifier(n_estimators=100, class_weight="balanced", random_state=7)
        model.fit(x, y)
        sample = np.asarray([[float(feature_values.get(name, 0)) for name in FEATURES]], dtype=float)
        prediction = str(model.predict(sample)[0])
        classes = list(model.classes_)
        suspicious_index = classes.index("suspicious")
        probability = float(model.predict_proba(sample)[0][suspicious_index])

        explainer = shap.TreeExplainer(model)
        explanation = explainer(sample)
        shap_values = explanation.values
        if isinstance(shap_values, list):
            contributions = np.asarray(shap_values[suspicious_index])[0]
        else:
            shap_values = np.asarray(shap_values)
            contributions = shap_values[0, :, suspicious_index] if shap_values.ndim == 3 else shap_values[0]
        top = sorted(zip(FEATURES, contributions), key=lambda pair: abs(float(pair[1])), reverse=True)[:3]
        return {
            "status": "available",
            "prediction": prediction,
            "suspicious_probability": round(probability * 100, 1),
            "source": source,
            "reasons": [
                {"feature": FEATURE_LABELS[name], "contribution": f"{float(value) * 100:+.1f} percentage points"}
                for name, value in top if abs(float(value)) > 0.0001
            ],
        }
    except Exception as exc:
        return {"status": "unavailable", "message": f"ML/SHAP could not explain this file: {exc}"}
