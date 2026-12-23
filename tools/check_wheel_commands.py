"""Smoke test the installed wheel from an empty working directory."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path


def main() -> None:
    rf = Path(sys.prefix) / ("Scripts/rf.exe" if os.name == "nt" else "bin/rf")
    assert rf.is_file(), f"rf entry point missing: {rf}"
    with tempfile.TemporaryDirectory(prefix="rf-wheel-") as tmp:
        root = Path(tmp)
        rules = root / "rules"
        rules.mkdir()
        (rules / "smoke.yml").write_text(
            """title: Wheel smoke rule
id: 805b83ad-0eb2-43d2-9adb-55bb7fd1e30d
logsource:
  product: windows
detection:
  selection:
    EventID: 4624
  condition: selection
level: low
""",
            encoding="utf-8",
        )
        env = dict(os.environ, RANGEFORGE_HOME=str(root / "home"))
        checks = (
            (["rules", "stats", str(rules)], 0, "rules compiled"),
            (
                ["coverage", "run", "--rules", str(rules), "--limit", "1"],
                1,
                "captures missing or corrupt",
            ),
            (["bench", "report"], 1, "Tasks missing"),
            (["harden", "check"], 1, "Inventory missing"),
        )
        for args, code, message in checks:
            proc = subprocess.run(
                [str(rf), *args],
                cwd=root,
                env=env,
                text=True,
                encoding="utf-8",
                capture_output=True,
                timeout=90,
                check=False,
            )
            output = proc.stdout + proc.stderr
            assert proc.returncode == code, (args, proc.returncode, output)
            assert message in output and "Traceback" not in output, (args, output)
            print(f"rf {' '.join(args[:2])}: exit {code}, {message}")


if __name__ == "__main__":
    main()
