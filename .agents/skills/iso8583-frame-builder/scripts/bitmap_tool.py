"""Validador, decodificador y codificador de Bitmaps ISO 8583 (64 / 128 bits)."""

from __future__ import annotations

import argparse
import sys


def decode_bitmap(hex_bitmap: str) -> tuple[list[int], list[str]]:
    """Decodifica un bitmap hexadecimal de 64 o 128 bits y valida su estructura."""
    cleaned = hex_bitmap.strip().upper()
    errors: list[str] = []

    if len(cleaned) not in (16, 32):
        raise ValueError(
            f"Longitud inválida ({len(cleaned)} chars hex). Se esperan 16 (64 bits) o 32 (128 bits)."
        )

    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"Bitmap no es hexadecimal válido: {cleaned}") from exc

    bits = "".join(f"{byte:08b}" for byte in raw)
    active = [idx + 1 for idx, bit in enumerate(bits) if bit == "1"]

    has_secondary = 1 in active
    if has_secondary and len(cleaned) != 32:
        errors.append("El bit 1 está activo pero falta el bitmap secundario (se requieren 32 chars hex).")
    if not has_secondary and len(cleaned) == 32:
        errors.append("Se proveyeron 32 chars hex pero el bit 1 (bitmap secundario) está inactivo.")

    return active, errors


def encode_bitmap(fields: list[int]) -> str:
    """Construye un bitmap hexadecimal de 64 o 128 bits a partir de una lista de DEs."""
    if not fields:
        raise ValueError("Debe indicar al menos un Data Element.")

    invalid = [de for de in fields if de < 2 or de > 128]
    if invalid:
        raise ValueError(f"Data Elements fuera de rango [2..128]: {invalid}")

    needs_secondary = any(de > 64 for de in fields)
    total_bits = 128 if needs_secondary else 64
    bit_array = ["0"] * total_bits

    if needs_secondary:
        bit_array[0] = "1"
    for de in fields:
        bit_array[de - 1] = "1"

    binary_str = "".join(bit_array)
    hex_chars = [f"{int(binary_str[i:i + 8], 2):02X}" for i in range(0, total_bits, 8)]
    return "".join(hex_chars)


def main() -> int:
    parser = argparse.ArgumentParser(description="Herramienta de Bitmap ISO 8583")
    subparsers = parser.add_subparsers(dest="command", required=True)

    decode_p = subparsers.add_parser("decode", help="Decodificar y validar un bitmap hex")
    decode_p.add_argument("bitmap", help="Bitmap en hexadecimal (16 o 32 caracteres)")

    encode_p = subparsers.add_parser("encode", help="Generar bitmap hex a partir de DEs")
    encode_p.add_argument("fields", nargs="+", type=int, help="Números de DE (2..128)")

    args = parser.parse_args()

    try:
        if args.command == "decode":
            active, errors = decode_bitmap(args.bitmap)
            print(f"Bits activos ({len(active)}): {active}")
            if errors:
                for err in errors:
                    print(f"ERROR: {err}", file=sys.stderr)
                return 1
            print("Bitmap válido.")
            return 0

        if args.command == "encode":
            result = encode_bitmap(args.fields)
            print(result)
            return 0
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
