"""Simulated TR-31 / AKB key block encoder, decoder, and usage enforcement."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Set

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


VALID_USAGES: Set[str] = {"K0", "D0", "M3", "P0"}
VALID_ALGORITHMS: Set[str] = {"A", "H"}
VALID_MODES: Set[str] = {"B", "C", "E", "V"}


class TR31Error(ValueError):
    """Raised on malformed, tampered, or policy-violating TR-31 key blocks."""


@dataclass(frozen=True)
class TR31Header:
    version_id: str
    length: int
    key_usage: str
    algorithm: str
    mode_of_use: str
    key_version: str
    exportability: str
    num_opt_blocks: str = "00"
    reserved: str = "00"

    def encode(self) -> str:
        if self.version_id != "D":
            raise TR31Error(f"Unsupported TR-31 version: {self.version_id}")
        if self.key_usage not in VALID_USAGES:
            raise TR31Error(f"Unsupported TR-31 key usage: {self.key_usage}")
        if self.algorithm not in VALID_ALGORITHMS:
            raise TR31Error(f"Unsupported TR-31 algorithm: {self.algorithm}")
        if self.mode_of_use not in VALID_MODES:
            raise TR31Error(f"Unsupported TR-31 mode: {self.mode_of_use}")
        if len(self.key_version) != 2 or not self.key_version.isdigit():
            raise TR31Error("key_version must be 2 digits")
        if self.exportability not in {"N", "E"}:
            raise TR31Error("exportability must be 'N' or 'E'")

        header = (
            f"{self.version_id}"
            f"{self.length:04d}"
            f"{self.key_usage}"
            f"{self.algorithm}"
            f"{self.mode_of_use}"
            f"{self.key_version}"
            f"{self.exportability}"
            f"{self.num_opt_blocks}"
            f"{self.reserved}"
        )
        if len(header) != 16:
            raise TR31Error("TR-31 header must be exactly 16 bytes")
        return header

    @classmethod
    def parse(cls, raw_header: str) -> "TR31Header":
        if len(raw_header) != 16:
            raise TR31Error("Invalid TR-31 header length")
        try:
            length = int(raw_header[1:5])
        except ValueError as exc:
            raise TR31Error("Invalid TR-31 block length") from exc
        header = cls(
            version_id=raw_header[0],
            length=length,
            key_usage=raw_header[5:7],
            algorithm=raw_header[7],
            mode_of_use=raw_header[8],
            key_version=raw_header[9:11],
            exportability=raw_header[11],
            num_opt_blocks=raw_header[12:14],
            reserved=raw_header[14:16],
        )
        header.encode()
        return header


def wrap_key_tr31(
    kek: bytes,
    target_key: bytes,
    key_usage: str,
    algorithm: str = "A",
    mode_of_use: str = "B",
    key_version: str = "01",
    exportability: str = "N",
) -> str:
    """Wrap a symmetric key inside a simulated TR-31 key block using AES-GCM under the KEK."""
    if len(kek) not in (16, 24, 32):
        raise TR31Error("KEK must be 128, 192, or 256 bits")
    if key_usage == "K0":
        raise TR31Error("KEK/DEK separation violation: cannot wrap a KEK as a working key")
    if not target_key:
        raise TR31Error("Target key cannot be empty")

    nonce = os.urandom(12)
    # Payload length in hex: 2 * (12 nonce + len(target_key) + 16 GCM tag)
    wrapped_hex_len = 2 * (12 + len(target_key) + 16)
    total_len = 16 + wrapped_hex_len
    header = TR31Header(
        version_id="D",
        length=total_len,
        key_usage=key_usage,
        algorithm=algorithm,
        mode_of_use=mode_of_use,
        key_version=key_version,
        exportability=exportability,
    )
    header_str = header.encode()
    ciphertext = AESGCM(kek).encrypt(nonce, target_key, header_str.encode("ascii"))
    return f"{header_str}{(nonce + ciphertext).hex().upper()}"


def unwrap_key_tr31(kek: bytes, key_block: str, expected_usage: str | None = None) -> tuple[TR31Header, bytes]:
    """Verify and unwrap a simulated TR-31 key block using the KEK."""
    if len(key_block) < 16:
        raise TR31Error("TR-31 key block too short")
    header_str = key_block[:16]
    header = TR31Header.parse(header_str)
    if len(key_block) != header.length:
        raise TR31Error("TR-31 key block length mismatch")
    if expected_usage and header.key_usage != expected_usage:
        raise TR31Error(
            f"TR-31 key usage mismatch: expected {expected_usage}, got {header.key_usage}"
        )

    try:
        raw_payload = bytes.fromhex(key_block[16:])
    except ValueError as exc:
        raise TR31Error("Malformed hex payload in TR-31 block") from exc

    if len(raw_payload) < 28:
        raise TR31Error("TR-31 payload too short")

    nonce, ciphertext = raw_payload[:12], raw_payload[12:]
    try:
        key_bytes = AESGCM(kek).decrypt(nonce, ciphertext, header_str.encode("ascii"))
    except Exception as exc:
        raise TR31Error("TR-31 authentication/unwrapping failed") from exc

    return header, key_bytes
