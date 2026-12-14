import json
import shutil
import subprocess
import sys


def run(command, *args):
    return subprocess.run([*command, *args], capture_output=True, encoding="utf-8", timeout=30)


def main():
    exe = shutil.which("netwatch")
    if exe is None:
        raise SystemExit("No está instalado el comando netwatch")
    version = run([exe], "--version")
    assert version.returncode == 0 and version.stdout.startswith("netwatch "), version
    for command in ([exe], [sys.executable, "-m", "netwatch"]):
        result = run(command, "--json", "--dry-run", "--no-sysmon")
        assert result.returncode == 2 and not result.stderr, result
        records = [json.loads(line) for line in result.stdout.splitlines()]
        assert len(records) >= 8 and any(rec["severity"] == "CRITICO" for rec in records)
        assert not any(a["rule_id"] == "R050" for rec in records for a in rec["alerts"])
    table = run([exe], "--once", "--simulate")
    assert table.returncode == 2 and "netwatch" in table.stdout and not table.stderr, table
    print(f"Smoke OK: {version.stdout.strip()}, tabla y {len(records)} registros JSON")


if __name__ == "__main__":
    main()
