# ML Network Intrusion Detection System

This project trains a model on labeled CICIDS2017 network flows and uses it to triage TCP and UDP traffic in existing PCAP and PCAPNG captures. Each alert records the flow endpoints, an attack score, a predicted attack family, and the SHAP contributions that most influenced the score.

## How it works

~~~mermaid
flowchart LR
    A[Labeled CICIDS2017 CSVs] --> B[Normalize labels and build flow features]
    B --> C[Train random forest]
    C --> D[Choose threshold using validation flows]
    D --> E[Evaluate on held-out test flows]
    E --> F[Save model and threshold]
    G[PCAP or PCAPNG] --> H[Scapy bidirectional flow extraction]
    H --> I[Build the same feature schema]
    F --> J[Score each completed flow]
    I --> J
    J --> K[Explain flagged flows with SHAP]
    K --> L[Write JSONL alerts]
~~~

### Features and labels

The model uses five numeric features. The direction-independent counts let the CSV loader and the capture reader build the same feature schema even when they encounter the two endpoints in a different order.

| Feature | Meaning |
| --- | --- |
| `duration_us` | Time between the first and last packet, in microseconds |
| `packet_count` | Combined packet count across both directions |
| `minor_direction_packets` | Packet count in the direction with fewer packets |
| `payload_bytes` | Combined TCP or UDP payload bytes |
| `minor_direction_payload_bytes` | Payload bytes in the direction with fewer payload bytes |

The two minimums are calculated independently. IP addresses and ports identify flows and provide alert context. The classifier uses the five numeric features above.

| CICIDS2017 label | Model category |
| --- | --- |
| BENIGN | Benign |
| DoS variants and DDoS | DoS |
| PortScan | Port Scan |
| FTP-Patator, SSH-Patator, Web Attack Brute Force | Brute Force |
| Infiltration | Infiltration |
| Other attack labels, such as Bot | Other Attack |

### Model, threshold, and false positives

The scikit-learn random forest uses class weighting to help it learn from imbalanced data. The attack score is `1 - P(Benign)`. A flow is flagged when its score meets or exceeds the saved threshold. The alert category is the highest-scoring attack class the model learned.

The training command chooses the threshold that yields the highest validation precision while meeting `--min-recall`, which defaults to `0.80`. Ties favor higher recall and then the higher threshold. The recall floor applies to validation. The test split measures what happens on unseen flows.

Compare `baseline_test` at threshold `0.5` with `tuned_test`. Review these measures together.

| Measure | What it tells a SOC analyst |
| --- | --- |
| Precision | Fraction of generated alerts that corresponded to labeled attacks |
| Recall | Fraction of labeled attacks that generated an alert |
| False positives and false-positive rate | Number and fraction of benign flows that generated an alert |
| Average precision | How well the scores rank attacks across thresholds on the test set |
| Per-category detected and correctly triaged counts | How many flows in each test category were flagged and how many also received the correct category |

### Packet capture and SHAP

Scapy reads the capture one packet at a time. The scanner groups TCP and UDP packets by protocol and endpoint pair in both directions. It completes flows after 30 seconds idle, 120 seconds maximum age, a TCP reset, capacity pressure at 100,000 active flows, or the end of the file. The first observed endpoint appears as the source. The parser skips fragmented IP traffic and protocols outside TCP and UDP.

The scanner scores batches of completed flows. For each alert, TreeSHAP measures how each feature moved the attack score relative to its SHAP baseline. Positive contributions push the score higher and negative contributions push it lower. The full set of contributions plus the baseline reconstructs the attack score. An explanation describes the model's decision. The analyst still needs traffic and host evidence to confirm the activity.

## Quick start on Windows

Use PowerShell and Python 3.11 or newer. Run the commands from the repository root. For the original local checkout, use `Set-Location D:\ml-nids`.

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m nids --help
~~~

### 1. Prepare CICIDS2017 training data

1. Download and extract **MachineLearningCSV** into `data\`. The loader expects the original CICIDS2017 flow CSV headers and trims their leading and trailing whitespace. [UNB CICIDS2017 dataset](https://www.unb.ca/cic/datasets/ids-2017.html)
2. Assign capture sessions to three disjoint groups for training, validation, and test. Keep rows from an overlapping capture or session in a single group. Each split needs both benign and attack flows.
3. Create one CSV per split using the original headings, or pass multiple source files per split. The example below assumes you named the prepared files `train.csv`, `validation.csv`, and `test.csv`.
4. Check the per-split category counts in the report. CICIDS2017 contains attack families concentrated in specific sessions. A category needs training examples for the model to predict it, and it needs independent test examples for you to measure performance on it.

### 2. Train the model and save the report

~~~powershell
New-Item -ItemType Directory -Force artifacts | Out-Null
.\.venv\Scripts\python.exe -m nids train `
    --train data\train.csv `
    --validation data\validation.csv `
    --test data\test.csv `
    --model artifacts\nids.joblib `
    --min-recall 0.80 |
    Set-Content -Encoding utf8 artifacts\evaluation.json
~~~

The model artifact contains the fitted classifier, selected threshold, and feature schema version. The evaluation report includes category coverage and counts of rows dropped for missing or invalid input. Load model artifacts from sources you trust.

### 3. Scan a capture

Place an authorized capture such as `sample.pcap` in `data\`. The scanner also accepts `.pcapng`.

~~~powershell
.\.venv\Scripts\python.exe -m nids scan data\sample.pcap `
    --model artifacts\nids.joblib `
    --explain-top 3 |
    Set-Content -Encoding utf8 artifacts\alerts.jsonl
~~~

Each line contains one flagged flow. A capture can produce zero alerts. The timestamps are Unix microseconds. The example below is formatted across multiple lines for readability and uses illustrative values.

~~~json
{
  "start_unix_us": 1733756400000000,
  "end_unix_us": 1733756400000200,
  "source": {"ip": "192.0.2.10", "port": 51000},
  "destination": {"ip": "192.0.2.20", "port": 443},
  "protocol": "TCP",
  "attack_score": 0.88,
  "threshold": 0.76,
  "predicted_category": "Port Scan",
  "shap_attack_baseline": 0.43,
  "shap_contributions": [
    {"feature": "packet_count", "value": 1, "attack_score_impact": 0.30},
    {"feature": "minor_direction_packets", "value": 0, "attack_score_impact": 0.18},
    {"feature": "duration_us", "value": 200, "attack_score_impact": -0.03}
  ]
}
~~~

Set `--explain-top 5` to show all feature contributions or `--explain-top 0` to omit SHAP. The attack score drives the alert decision. For the example above, an analyst could correlate the two endpoints with other nearby flows to see if the pattern repeats across destination ports.

## Project layout

| Path | Role |
| --- | --- |
| [nids/__main__.py](nids/__main__.py) | Command-line entry points for training and scanning |
| [nids/features.py](nids/features.py) | CICIDS2017 loading, category mapping, and shared features |
| [nids/pcap.py](nids/pcap.py) | Scapy capture reading and TCP/UDP flow aggregation |
| [nids/model.py](nids/model.py) | Training, threshold selection, evaluation, and SHAP alerts |
| [tests/test_pipeline.py](tests/test_pipeline.py) | Local tests for feature extraction, thresholds, labels, and end-to-end alerts |
| [requirements.txt](requirements.txt) | Python dependencies |

Local datasets, captures, generated alerts, virtual environments, and model artifacts are excluded from Git.

## Verify locally

~~~powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
~~~

The tests generate synthetic flow rows and a temporary capture to verify that the pipeline works. Detection performance and false-positive reduction on real traffic still need to be measured. Scapy and CICFlowMeter can produce different flow boundaries and payload counts, so hold-out results from CSVs measure performance on CSV features. Evaluate separately on labeled PCAPs that resemble the intended monitoring environment. CICIDS2017 also has documented capture and label issues. [Dataset analysis and regenerated labels](https://intrusion-detection.distrinet-research.be/WTMC2021/tools_datasets.html)
