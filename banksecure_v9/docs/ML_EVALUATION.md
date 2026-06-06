# ML Evaluation

## Role in BankSecure

The regex classifier and risk engine identify concrete attack patterns such as
SQL injection, XSS, credential stuffing, and session hijacking. IsolationForest
is the behavioral layer. It prioritizes fingerprint windows that look unusual
relative to synthetic normal login windows and a rolling 48-hour feature history.

That split matches a honeypot: rules explain the attack, while ML raises risk for
unusually aggressive fingerprints without claiming it knows every attack class.

## Two-day local collection

For continuous local collection, run this command every 30 minutes:

```bash
python honeypot_api/ml_analyser.py --collect-only
```

For two days of local testing:

1. Keep the honeypot reachable and let the collector store feature windows in
   MongoDB collection `banksecure_honeypot.ml_feature_samples`.
2. Generate controlled demo traffic only when you need coverage for SQL, XSS,
   brute force, and scan behavior.
3. After about 48 hours, run the normal analyzer:

```bash
python honeypot_api/ml_analyser.py
```

Normal analyzer runs fit IsolationForest on:

- deterministic synthetic normal login windows
- rolling 48-hour collected feature windows
- the current live 24-hour fingerprint windows

## Labeled CSV evaluation

Use a sanitized login-attempt CSV. Do not store real passwords. Required columns:

```text
timestamp,fingerprint,username,password_raw_length,label
```

`pattern` is optional but useful. Labels such as `benign`, `normal`, and `0`
become benign. Any other label is evaluated as attack.

Run:

```bash
python honeypot_api/evaluate_ml.py --dataset honeypot_api/ml_dataset_template.csv
python honeypot_api/evaluate_ml.py --dataset path/to/labeled_attempts.csv
```

The evaluator groups rows per fingerprint, trains on benign windows plus
synthetic baselines, and reports confusion matrix, precision, recall, F1, and
accuracy. Prefer F1, recall, and false positives over raw accuracy when the
dataset has many more benign rows than attack rows.

## Data to collect

Useful sanitized fields:

- timestamp
- browser/session fingerprint or randomized fingerprint ID
- username candidate after removing personal identifiers if needed
- password length only
- classifier pattern if known
- label from manual review or controlled test

Keep separate test fingerprints that were not used during tuning. Generic
network-flow intrusion datasets can inspire attack traffic, but they do not map
directly to this app-level feature extractor.
