"""Auditoría PCI DSS: detector Luhn de shadow data y verificación de aislamiento de red."""

from __future__ import annotations

import argparse
import re
import sqlite3
import sys
from pathlib import Path

PAN_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
IGNORED_DIRS = {".git", "__pycache__", ".venv", "node_modules", ".pytest_cache"}
TEXT_EXTENSIONS = {".log", ".txt", ".json", ".py", ".md", ".yml", ".yaml", ".env", ".csv"}
SQLITE_EXTENSIONS = {".db", ".sqlite", ".sqlite3"}


def luhn_check(digits: str) -> bool:
    """Valida una secuencia numérica usando el algoritmo de Luhn."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def find_luhn_matches(text: str) -> list[str]:
    """Devuelve candidatos de PAN que pasan Luhn (enmascarados al reportar)."""
    matches: list[str] = []
    for raw in PAN_CANDIDATE_RE.findall(text):
        digits = re.sub(r"[ -]", "", raw)
        if luhn_check(digits):
            masked = f"{digits[:4]}****{digits[-4:]}"
            matches.append(masked)
    return matches


def scan_sqlite(db_path: Path) -> list[str]:
    """Escanea todas las tablas de una BD SQLite buscando posibles PANs."""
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
    """Verifica de forma básica que merchant-app no referencie cde_net en docker-compose.yml."""
    if not compose_path.exists():
        return []
    content = compose_path.read_text(encoding="utf-8", errors="ignore")
    issues: list[str] = []
    merchant_block = re.search(
        r"(?ms)^\s*merchant-app:\s*(.*?)(?=^\s{2}[a-zA-Z0-9_-]+:\s*|\Z)", content
    )
    if merchant_block and "cde_net" in merchant_block.group(1):
        issues.append("VIOLACIÓN PCI: 'merchant-app' referencia 'cde_net' en docker-compose.yml")
    return issues


def run_audit(root: Path) -> int:
    """Ejecuta el escaneo completo sobre el repositorio."""
    findings: list[str] = []
    vault_dir = (root / "services" / "token-vault-hsm").resolve()

    for path in root.rglob("*"):
        if any(part in IGNORED_DIRS for part in path.parts) or not path.is_file():
            continue
        if vault_dir in path.resolve().parents:
            continue

        suffix = path.suffix.lower()
        if suffix in SQLITE_EXTENSIONS:
            findings.extend(scan_sqlite(path))
        elif suffix in TEXT_EXTENSIONS:
            text = path.read_text(encoding="utf-8", errors="ignore")
            for lineno, line in enumerate(text.splitlines(), start=1):
                for masked in find_luhn_matches(line):
                    findings.append(f"{path}:{lineno}: posible PAN Luhn {masked}")

    findings.extend(check_compose_isolation(root / "docker-compose.yml"))

    if findings:
        print("HALLAZGOS DE AUDITORÍA PCI:")
        for item in findings:
            print(f"  - {item}")
        return 1

    print("Auditoría PCI limpia: 0 fugas Luhn y aislamiento de red correcto.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Auditoría PCI DSS (Luhn + aislamiento de red)")
    parser.add_argument("--root", default=".", help="Ruta raíz del repositorio")
    args = parser.parse_args()
    return run_audit(Path(args.root).resolve())


if __name__ == "__main__":
    raise SystemExit(main())
