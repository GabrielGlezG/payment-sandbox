"""Auditoría PCI DSS: detector Luhn de shadow data y verificación de aislamiento de red."""

from __future__ import annotations

import argparse
import re
import sqlite3
from pathlib import Path

PAN_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
IGNORED_DIRS = {".git", "__pycache__", ".venv", "node_modules", ".pytest_cache"}
TEXT_EXTENSIONS = {".log", ".txt", ".json", ".py", ".md", ".yml", ".yaml", ".env", ".csv"}
SQLITE_EXTENSIONS = {".db", ".sqlite", ".sqlite3"}


def luhn_check(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    for idx, ch in enumerate(digits[::-1]):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def find_luhn_matches(text: str) -> list[str]:
    matches: list[str] = []
    for raw in PAN_CANDIDATE_RE.findall(text):
        digits = re.sub(r"[ -]", "", raw)
        if luhn_check(digits):
            matches.append(f"{digits[:4]}****{digits[-4:]}")
    return matches


def is_test_file(path: Path) -> bool:
    parts = {p.lower() for p in path.parts}
    return "tests" in parts or path.name.startswith("test_")


def scan_sqlite(db_path: Path) -> list[str]:
    findings: list[str] = []
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        cur = conn.cursor()
        tables = [row[0] for row in cur.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        for table in tables:
            for row in cur.execute(f'SELECT * FROM "{table}"'):
                row_text = " ".join(str(cell) for cell in row if cell is not None)
                for masked in find_luhn_matches(row_text):
                    findings.append(f"{db_path} [tabla={table}]: posible PAN {masked}")
        conn.close()
    except sqlite3.Error as exc:
        findings.append(f"{db_path}: error leyendo SQLite ({exc})")
    return findings


def check_compose_isolation(compose_path: Path) -> list[str]:
    if not compose_path.exists():
        return []
    content = compose_path.read_text(encoding="utf-8", errors="ignore")
    issues: list[str] = []
    for svc in ("merchant-app", "merchant-ui", "waf"):
        block = re.search(rf"(?ms)^\s*{svc}:\s*(.*?)(?=^\s{{2}}[a-zA-Z0-9_-]+:\s*|\Z)", content)
        if block and "cde_net" in block.group(1):
            issues.append(f"VIOLACIÓN PCI: '{svc}' referencia 'cde_net' en docker-compose.yml")
    return issues


def run_audit(root: Path, include_tests: bool = False) -> int:
    prod_findings: list[str] = []
    test_findings: list[str] = []
    vault_dir = (root / "services" / "token-vault-hsm").resolve()

    for path in root.rglob("*"):
        if any(part in IGNORED_DIRS for part in path.parts) or not path.is_file():
            continue
        if vault_dir in path.resolve().parents:
            continue

        suffix = path.suffix.lower()
        target = test_findings if is_test_file(path) else prod_findings
        if suffix in SQLITE_EXTENSIONS:
            target.extend(scan_sqlite(path))
        elif suffix in TEXT_EXTENSIONS:
            text = path.read_text(encoding="utf-8", errors="ignore")
            for lineno, line in enumerate(text.splitlines(), start=1):
                for masked in find_luhn_matches(line):
                    target.append(f"{path}:{lineno}: posible PAN Luhn {masked}")

    prod_findings.extend(check_compose_isolation(root / "docker-compose.yml"))

    if test_findings and not include_tests:
        print(f"INFO: {len(test_findings)} coincidencias sintéticas omitidas en archivos de pruebas (usa --include-tests para verlas).")

    report = prod_findings + (test_findings if include_tests else [])
    if report:
        print("HALLAZGOS DE AUDITORÍA PCI:")
        for item in report:
            print(f"  - {item}")
        return 1

    print("Auditoría PCI limpia: 0 fugas Luhn en producción y aislamiento de red correcto.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Auditoría PCI DSS (Luhn + aislamiento de red)")
    parser.add_argument("--root", default=".", help="Ruta raíz del repositorio")
    parser.add_argument("--include-tests", action="store_true", help="Incluir archivos de prueba en el resultado")
    args = parser.parse_args()
    return run_audit(Path(args.root).resolve(), include_tests=args.include_tests)


if __name__ == "__main__":
    raise SystemExit(main())
