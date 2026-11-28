"""Print redaction recall metrics and a few worked examples."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from app.redaction import evaluate, load_samples, redact  # noqa: E402

if __name__ == "__main__":
    samples = load_samples()
    print(json.dumps({"samples": len(samples), **evaluate(samples)}, ensure_ascii=False, indent=2))
    for index in (0, 1, 2, 3):
        if index < len(samples):
            print(f"\n[{index}] input: {samples[index]['text']}")
            print(f"    output: {redact(samples[index]['text'])[0]}")
