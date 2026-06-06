"""
Evaluate BankSecure's IsolationForest layer on labeled login-attempt CSV data.

Required CSV columns:
  timestamp,fingerprint,username,password_raw_length,label

Optional columns:
  pattern

Labels are collapsed per fingerprint window. Values such as benign, normal,
legit, legitimate, and 0 are treated as benign; every other label is attack.
This evaluates the behavioral anomaly layer, not the regex pattern classifier.
"""

import argparse
import csv
import random
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from sklearn.ensemble import IsolationForest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from honeypot_api.ml_analyser import CONTAMINATION, extract_features, synthetic_normal_features

BENIGN_LABELS = {"0", "benign", "legit", "legitimate", "normal", "user"}


def parse_timestamp(value: str) -> datetime:
    raw = value.strip().replace("Z", "+00:00")
    dt = datetime.fromisoformat(raw)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def is_attack_label(value: str) -> bool:
    return value.strip().lower() not in BENIGN_LABELS


def load_groups(path: Path) -> list:
    groups = defaultdict(list)
    labels = defaultdict(bool)
    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        required = {"timestamp", "fingerprint", "username", "password_raw_length", "label"}
        missing = required - set(reader.fieldnames or [])
        if missing:
            raise ValueError(f"CSV missing required columns: {', '.join(sorted(missing))}")
        for row in reader:
            fp = row["fingerprint"].strip()
            if not fp:
                continue
            groups[fp].append({
                "timestamp": parse_timestamp(row["timestamp"]),
                "username": row.get("username", ""),
                "password_raw_length": int(float(row.get("password_raw_length") or 0)),
                "pattern": row.get("pattern", ""),
            })
            labels[fp] = labels[fp] or is_attack_label(row["label"])
    return [
        {"fingerprint": fp, "features": extract_features(fp, rows), "attack": labels[fp]}
        for fp, rows in groups.items()
    ]


def split_groups(groups: list, test_ratio: float, seed: int) -> tuple:
    rng = random.Random(seed)
    benign = [g for g in groups if not g["attack"]]
    attacks = [g for g in groups if g["attack"]]
    rng.shuffle(benign)
    rng.shuffle(attacks)

    def cut(rows):
        n_test = max(1, round(len(rows) * test_ratio)) if rows else 0
        return rows[n_test:], rows[:n_test]

    benign_train, benign_test = cut(benign)
    # IsolationForest learns normal behavior here; keep labeled attacks for evaluation.
    return benign_train, benign_test + attacks


def metrics(y_true: list, y_pred: list) -> dict:
    tp = sum(t and p for t, p in zip(y_true, y_pred))
    tn = sum((not t) and (not p) for t, p in zip(y_true, y_pred))
    fp = sum((not t) and p for t, p in zip(y_true, y_pred))
    fn = sum(t and (not p) for t, p in zip(y_true, y_pred))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    accuracy = (tp + tn) / len(y_true) if y_true else 0.0
    return {
        "tp": tp, "tn": tn, "fp": fp, "fn": fn,
        "precision": precision, "recall": recall, "f1": f1, "accuracy": accuracy,
    }


def main():
    parser = argparse.ArgumentParser(description="Evaluate BankSecure IsolationForest on labeled login attempts")
    parser.add_argument("--dataset", required=True, type=Path, help="labeled login-attempt CSV")
    parser.add_argument("--test-ratio", type=float, default=0.3, help="fingerprint groups reserved for test")
    parser.add_argument("--contamination", type=float, default=CONTAMINATION)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--no-synthetic", action="store_true", help="do not add synthetic benign windows to training")
    args = parser.parse_args()

    groups = load_groups(args.dataset)
    benign_train, test = split_groups(groups, args.test_ratio, args.seed)
    if not test:
        raise SystemExit("Need labeled test fingerprint groups. Add benign and attack windows to the CSV.")

    train_rows = [g["features"] for g in benign_train]
    if not args.no_synthetic:
        train_rows += synthetic_normal_features()
    if len(train_rows) < 2:
        raise SystemExit("Need at least two benign training windows or enable synthetic baselines.")

    model = IsolationForest(
        n_estimators=160,
        contamination=args.contamination,
        random_state=args.seed,
        n_jobs=-1,
    )
    model.fit(np.array(train_rows))
    preds = model.predict(np.array([g["features"] for g in test]))
    y_true = [g["attack"] for g in test]
    y_pred = [p == -1 for p in preds]
    out = metrics(y_true, y_pred)

    print("\nBankSecure IsolationForest evaluation")
    print(f"Dataset fingerprint windows : {len(groups)}")
    print(f"Benign training windows     : {len(benign_train)}")
    print(f"Training rows used          : {len(train_rows)}")
    print(f"Test windows                : {len(test)} "
          f"(attack={sum(y_true)}, benign={len(y_true) - sum(y_true)})")
    print(f"Contamination               : {args.contamination:.3f}")
    print("\nConfusion matrix (attack = positive)")
    print("                  Pred attack  Pred benign")
    print(f"Actual attack     {out['tp']:>11}  {out['fn']:>11}")
    print(f"Actual benign     {out['fp']:>11}  {out['tn']:>11}")
    print("\nMetrics")
    print(f"Precision : {out['precision']:.3f}")
    print(f"Recall    : {out['recall']:.3f}")
    print(f"F1        : {out['f1']:.3f}")
    print(f"Accuracy  : {out['accuracy']:.3f}")


if __name__ == "__main__":
    main()
