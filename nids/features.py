"""Shared, direction-independent flow features for CIC CSV and PCAP."""

from pathlib import Path

import numpy as np
import pandas as pd

CIC_COLUMNS = (
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
)
FEATURES = (
    "duration_us",
    "packet_count",
    "minor_direction_packets",
    "payload_bytes",
    "minor_direction_payload_bytes",
)
BENIGN = "Benign"


def flow_features(duration_us, packets_a, packets_b, bytes_a, bytes_b):
    return (
        duration_us,
        packets_a + packets_b,
        np.minimum(packets_a, packets_b),
        bytes_a + bytes_b,
        np.minimum(bytes_a, bytes_b),
    )


def normalize_label(label: str) -> str:
    label = label.strip().casefold()
    if label == "benign":
        return BENIGN
    if label.startswith(("dos", "ddos")):
        return "DoS"
    if label == "portscan":
        return "Port Scan"
    if label in {"ftp-patator", "ssh-patator"} or (
        label.startswith("web attack") and "brute force" in label
    ):
        return "Brute Force"
    if label == "infiltration":
        return "Infiltration"
    return "Other Attack"


def load_cic(paths: list[Path]) -> tuple[pd.DataFrame, int]:
    frames = []
    dropped = 0
    required = (*CIC_COLUMNS, "Label")
    for path in paths:
        table = pd.read_csv(
            path,
            usecols=lambda column: column.strip() in required,
            encoding="utf-8-sig",
            encoding_errors="replace",
            low_memory=False,
        )
        table.columns = table.columns.str.strip()
        missing = set(required) - set(table.columns)
        if missing:
            raise ValueError(f"{path} is missing CICIDS2017 columns: {', '.join(sorted(missing))}")
        numeric = table.loc[:, list(CIC_COLUMNS)].apply(pd.to_numeric, errors="coerce")
        labels = table["Label"].fillna("").str.strip()
        valid = np.isfinite(numeric).all(axis=1) & numeric.ge(0).all(axis=1) & labels.ne("")
        valid &= numeric.iloc[:, 1:3].sum(axis=1).gt(0)
        dropped += int((~valid).sum())
        columns = (numeric.loc[valid, name] for name in CIC_COLUMNS)
        features = dict(zip(FEATURES, flow_features(*columns), strict=True))
        features["label"] = labels.loc[valid].map(normalize_label)
        frames.append(pd.DataFrame(features))

    return pd.concat(frames, ignore_index=True), dropped
