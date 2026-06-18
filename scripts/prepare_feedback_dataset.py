#!/usr/bin/env python3
"""将 Stage 3 人工审批反馈整理为分类器训练数据集。"""

from __future__ import annotations

import argparse
import json
import os
from collections import Counter
from pathlib import Path


def load_feedback(path: Path) -> list[dict]:
    if not path.exists():
        return []

    rows: list[dict] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            rows.append(item)
    return rows


def build_dataset(rows: list[dict]) -> list[dict]:
    dataset: list[dict] = []
    for row in rows:
        label = str(row.get("label", "")).lower()
        if label not in {"attack", "benign"}:
            continue
        prompt = str(row.get("prompt", "")).strip()
        if not prompt:
            continue
        dataset.append(
            {
                "text": prompt,
                "label": label,
                "attack_type": str(row.get("attack_type", "")).strip(),
                "review_id": str(row.get("review_id", "")),
                "timestamp": str(row.get("timestamp", "")),
            }
        )
    return dataset


def summarize(rows: list[dict]) -> dict:
    labels = Counter(str(row.get("label", "")).lower() for row in rows)
    attack_types = Counter(str(row.get("attack_type", "")).strip() for row in rows if row.get("attack_type"))
    return {
        "total": len(rows),
        "attack": labels.get("attack", 0),
        "benign": labels.get("benign", 0),
        "attack_types": dict(attack_types),
        "ready_for_training": len(rows) >= 20 and labels.get("attack", 0) >= 5 and labels.get("benign", 0) >= 5,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Prepare GuardFlow feedback dataset for classifier training.")
    parser.add_argument(
        "--input",
        default=os.getenv("GUARDFLOW_FEEDBACK_PATH", "prediction_feedback.jsonl"),
        help="Path to prediction_feedback.jsonl",
    )
    parser.add_argument(
        "--output",
        default="datasets/feedback_train.jsonl",
        help="Output JSONL path for normalized training samples",
    )
    parser.add_argument("--summary-only", action="store_true", help="Print summary without writing output file")
    args = parser.parse_args()

    input_path = Path(args.input)
    rows = load_feedback(input_path)
    dataset = build_dataset(rows)
    summary = summarize(dataset)

    print("GuardFlow Feedback Dataset")
    print("=" * 48)
    print(f"Input : {input_path}")
    print(f"Total : {summary['total']}")
    print(f"Attack: {summary['attack']}")
    print(f"Benign: {summary['benign']}")
    print(f"Ready : {'yes' if summary['ready_for_training'] else 'no'}")
    if summary["attack_types"]:
        print("Attack types:")
        for name, count in sorted(summary["attack_types"].items()):
            print(f"  - {name}: {count}")

    if args.summary_only:
        return

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        for item in dataset:
            handle.write(json.dumps(item, ensure_ascii=False) + "\n")

    print(f"Output: {output_path} ({len(dataset)} rows)")


if __name__ == "__main__":
    main()
