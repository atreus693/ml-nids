"""Command line entry point for the NIDS."""

import argparse
import json
from pathlib import Path

from nids.features import FEATURES
from nids.model import scan, train


def main():
    parser = argparse.ArgumentParser(description="Train and run an offline flow-based NIDS.")
    commands = parser.add_subparsers(dest="command", required=True)

    fit = commands.add_parser("train", help="Train from labeled CICIDS2017 flow CSVs.")
    for split in ("train", "validation", "test"):
        fit.add_argument(f"--{split}", nargs="+", type=Path, required=True, metavar="CSV")
    fit.add_argument("--model", type=Path, required=True)
    fit.add_argument("--min-recall", type=float, default=0.80)

    detect = commands.add_parser("scan", help="Read a PCAP or PCAPNG and emit JSONL alerts.")
    detect.add_argument("capture", type=Path)
    detect.add_argument("--model", type=Path, required=True)
    detect.add_argument("--explain-top", type=int, choices=range(len(FEATURES) + 1), default=3)

    args = parser.parse_args()
    try:
        if args.command == "train":
            if not 0 < args.min_recall <= 1:
                parser.error("--min-recall must be greater than 0 and at most 1.")
            splits = {"train": args.train, "validation": args.validation, "test": args.test}
            if any(args.model.resolve() == path.resolve() for paths in splits.values() for path in paths):
                parser.error("--model must point to a separate output file.")
            report = train(splits, args.model, args.min_recall)
            print(json.dumps(report, indent=2, allow_nan=False))
        else:
            from scapy.error import Scapy_Exception

            from nids.pcap import read_flows

            try:
                for line in scan(read_flows(args.capture), args.model, args.explain_top):
                    print(line)
            except Scapy_Exception as exc:
                parser.error(str(exc))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
