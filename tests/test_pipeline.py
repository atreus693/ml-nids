"""Verify the shared flow schema, the threshold, and the CLI on local fixtures."""

import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import numpy as np
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Padding
from scapy.utils import wrpcap

from nids.features import CIC_COLUMNS, normalize_label
from nids.model import choose_threshold
from nids.pcap import read_flows


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "nids", *map(str, args)],
        capture_output=True,
        text=True,
        check=True,
    )


class TestPipeline(unittest.TestCase):
    def test_threshold_excludes_empty_pr_endpoint(self):
        self.assertEqual(choose_threshold([0, 0, 1, 1], [0.1, 0.6, 0.5, 0.9], 0.5), 0.9)

    def test_target_label_mapping(self):
        samples = {
            "BENIGN": "Benign",
            "DoS Hulk": "DoS",
            " DDoS ": "DoS",
            "PortScan": "Port Scan",
            "SSH-Patator": "Brute Force",
            "Web Attack - Brute Force": "Brute Force",
            "Infiltration": "Infiltration",
            "Bot": "Other Attack",
        }
        for label, expected in samples.items():
            with self.subTest(label=label):
                self.assertEqual(normalize_label(label), expected)

    def test_pcap_flow_features(self):
        first = Ether() / IP(src="192.0.2.1", dst="192.0.2.2") / TCP(
            sport=51000, dport=443
        ) / b"abc"
        # Serialize the IP packet before adding Ethernet padding.
        first = Ether(bytes(first)) / Padding(b"\x00" * 5)
        reverse = Ether() / IP(src="192.0.2.2", dst="192.0.2.1") / TCP(
            sport=443, dport=51000
        ) / b"de"
        later = first.copy()
        ipv6 = Ether() / IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(
            sport=51000, dport=443
        )
        packets = [first, reverse, later, ipv6]
        for packet, timestamp in zip(packets, [100, 101, 132, 133], strict=True):
            packet.time = timestamp
        with tempfile.TemporaryDirectory() as folder:
            capture = Path(folder) / "flows.pcap"
            wrpcap(str(capture), packets)
            flows = list(read_flows(capture))
        self.assertEqual(len(flows), 3)
        self.assertEqual(flows[0].features(), {
            "duration_us": 1_000_000,
            "packet_count": 2,
            "minor_direction_packets": 1,
            "payload_bytes": 5,
            "minor_direction_payload_bytes": 2,
        })
        self.assertEqual(flows[2].source[0], "2001:db8::1")

    def test_cli_training_and_shap_alert(self):
        # Synthetic feature rows test program behavior only.
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            for offset, split in enumerate(("train", "validation", "test")):
                with (base / f"{split}.csv").open("w", newline="", encoding="utf-8") as file:
                    writer = csv.writer(file)
                    writer.writerow([f" {column}" for column in (*CIC_COLUMNS, "Label")])
                    for index in range(20):
                        writer.writerow([100_000 + index + offset, 10, 10, 100, 100, "BENIGN"])
                        writer.writerow([0, 1, 0, index + offset, 0, "PortScan"])
            model = base / "model.joblib"
            result = run_cli(
                "train", "--train", base / "train.csv", "--validation", base / "validation.csv",
                "--test", base / "test.csv", "--model", model,
            )
            report = json.loads(result.stdout)
            self.assertEqual(report["tuned_test"]["false_positives"], 0)
            self.assertEqual(report["tuned_test"]["by_category"]["Port Scan"]["detected"], 20)

            packet = Ether() / IP(src="192.0.2.1", dst="192.0.2.2") / TCP(
                sport=51000, dport=443
            )
            capture = base / "one-flow.pcap"
            wrpcap(str(capture), [packet])
            result = run_cli("scan", capture, "--model", model, "--explain-top", 5)
            alert = json.loads(result.stdout)
            self.assertEqual(alert["predicted_category"], "Port Scan")
            self.assertEqual(len(alert["shap_contributions"]), 5)
            total = sum(item["attack_score_impact"] for item in alert["shap_contributions"])
            np.testing.assert_allclose(alert["attack_score"], alert["shap_attack_baseline"] + total)
