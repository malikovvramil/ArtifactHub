"""Run a case without the GUI: python -m app.cli <evidence> <case folder>"""
import argparse
import sys
from pathlib import Path

from app.core import engine
from app.core.case import Case

if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser()
    parser.add_argument("evidence", type=Path)
    parser.add_argument("case", type=Path)
    parser.add_argument("--tools", nargs="*")
    args = parser.parse_args()
    case = Case(args.case)
    engine.run(case, args.evidence, args.tools, lambda m: print(m, flush=True))
    for row in case.db.execute("SELECT id, status, exit_code FROM jobs").fetchall():
        print(row)
    for row in case.db.execute("SELECT table_name, sum(rows) FROM outputs GROUP BY 1 ORDER BY 1").fetchall():
        print(row)
