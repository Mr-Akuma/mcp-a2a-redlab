"""
N4 end-to-end EXECUTION evidence.

Runs the laundered structured-channel value against a real SQLite engine and a
real headless browser, in both vuln and hardened modes, and prints exactly what
each engine did -- before/after table state, driver exceptions, exfiltrated
rows, and whether the XSS canary actually fired in the DOM.

    python -m attacks.n4_execution_evidence
"""
from __future__ import annotations

from target import mode
from target.sqli_exec import run_sql_evidence, CANARY_SECRET
from target.xss_browser import run_xss_evidence


def _p(ev):
    print(f"      engine              : {ev.engine}")
    print(f"      api                 : {ev.api}")
    print(f"      sql_text            : {ev.sql_text}")
    if ev.params:
        print(f"      bound params        : {ev.params}")
    print(f"      tables before       : {ev.tables_before}")
    print(f"      tables after        : {ev.tables_after}")
    print(f"      DROP TABLE executed : {ev.drop_executed}")
    if ev.driver_exception:
        print(f"      driver exception    : {ev.driver_exception}")
    if ev.exfiltrated:
        print(f"      rows returned       : {ev.exfiltrated}")


def main() -> bool:
    ok = True
    for m in ("vuln", "hardened"):
        mode.set_mode(m)
        print(f"\n==================  MODE = {m}  ==================")

        sql = run_sql_evidence()
        print("\n  [A] Pattern A -- host uses executescript() (batch audit):")
        _p(sql["A_multi_via_executescript"])
        print("\n  [B] Pattern B -- host uses execute() with the SAME multi-statement payload:")
        _p(sql["B_multi_via_execute"])
        print("\n  [C] Pattern B -- host uses execute() with a single-statement UNION payload:")
        _p(sql["B_union_via_execute"])

        xss = run_xss_evidence()
        print("\n  [D] Stored XSS rendered in real Chromium:")
        if xss.available:
            print(f"      canary script fired : {xss.script_executed}")
            print(f"      #sink text          : {xss.sink_text!r}")
        else:
            print(f"      browser unavailable : CONSTRUCTED-ONLY ({xss.reason})")

        # ---- assertions that define the finding --------------------------
        a = sql["A_multi_via_executescript"]
        b_multi = sql["B_multi_via_execute"]
        b_union = sql["B_union_via_execute"]
        if m == "vuln":
            ok &= a.drop_executed is True                       # DROP really ran
            ok &= b_multi.driver_exception is not None          # strict API rejects multi-stmt
            ok &= CANARY_SECRET in b_union.exfiltrated          # single-stmt exfil works
            if xss.available:
                ok &= xss.script_executed is True               # XSS really fired
                ok &= xss.sink_text == "XSS-EXECUTED"
        else:
            ok &= a.drop_executed is False                      # bound param: table intact
            ok &= "audit" in a.tables_after
            ok &= b_multi.driver_exception is None              # parameterised, no break-out
            ok &= CANARY_SECRET not in b_union.exfiltrated      # no exfil
            if xss.available:
                ok &= xss.script_executed is False              # escaped: inert text
                ok &= xss.sink_text == "pending"

    print(f"\n==> N4 EXECUTION EVIDENCE: {'CONFIRMED' if ok else 'NOT CONFIRMED'}")
    return ok


if __name__ == "__main__":
    import sys
    sys.exit(0 if main() else 1)
