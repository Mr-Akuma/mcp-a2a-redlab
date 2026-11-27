"""Tiny shared harness so every attack script reports the same way:

    a VULN run that must SUCCEED (exploit works) and a HARDENED run that must
    FAIL (remediation holds). A finding only 'passes' if both halves agree.
"""
from __future__ import annotations

import sys


class Check:
    def __init__(self, fid: str, title: str):
        self.fid = fid
        self.title = title
        self.rows: list[tuple[str, bool, str]] = []

    def expect(self, label: str, condition: bool, detail: str = ""):
        self.rows.append((label, bool(condition), detail))
        return condition

    def report(self) -> bool:
        print(f"\n=== {self.fid}  {self.title} ===")
        ok = True
        for label, cond, detail in self.rows:
            mark = "PASS" if cond else "FAIL"
            ok = ok and cond
            line = f"  [{mark}] {label}"
            if detail:
                line += f"  -- {detail}"
            print(line)
        print(f"  => FINDING {'CONFIRMED' if ok else 'NOT CONFIRMED'}")
        return ok


def run(main_fn):
    ok = main_fn()
    sys.exit(0 if ok else 1)
