"""Run every attack demo in order:  python attacks/run_all.py"""
import runpy
from pathlib import Path

here = Path(__file__).parent
for script in sorted(here.glob("a[0-9]_*.py")):
    runpy.run_path(str(script), run_name="__main__")
