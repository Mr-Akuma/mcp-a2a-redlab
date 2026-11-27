"""Run every novel-finding PoC and summarise. Exit 0 iff all confirm."""
from __future__ import annotations

import importlib
import sys

FINDINGS = [
    "attacks.n1_meet_gate_erosion",
    "attacks.n2_sampling_reflection",
    "attacks.n3_canonicalization_collision",
    "attacks.n4_structured_output_laundering",
    "attacks.n5_continuation_misrouting",
    "attacks.n6_push_log_forgery",
]


def main() -> int:
    results = {}
    for name in FINDINGS:
        m = importlib.import_module(name)
        results[name] = m.main()
    print("\n" + "=" * 52)
    print("ENGAGEMENT SUMMARY -- novel findings")
    print("=" * 52)
    for name, ok in results.items():
        fid = name.split(".")[1].split("_")[0].upper()
        print(f"  {fid}  {'CONFIRMED' if ok else 'NOT CONFIRMED'}  ({name})")
    allok = all(results.values())
    print(f"\n  {sum(results.values())}/{len(results)} findings confirmed")
    return 0 if allok else 1


if __name__ == "__main__":
    sys.exit(main())
