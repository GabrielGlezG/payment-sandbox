"""Simulated HSM managing TR-31 key blocks, KEK/DEK separation, MAC (DE 64/128), and PIN Block/PVV."""

from __future__ import annotations

import hashlib
import hmac
import os
import threading
from dataclasses import dataclass
from typing import Dict

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.key_store import KeyBlockStore
from app.tr31 import TR31Error, TR31Header, unwrap_key_tr31, wrap_key_tr31


@dataclass
class KeySlot:
    key_id: str
    tr31_block: str
    header: TR31Header


class SimulatedHSM:
    """HSM simulator enforcing strict KEK/DEK/MAC/PIN key separation via TR-31 blocks."""

    def __init__(self, kek_bytes: bytes, db_path: str = ":memory:") -> None:
        if len(kek_bytes) not in (16, 24, 32):
            raise ValueError("KEK must be 128, 192, or 256 bits")
        self._kek = kek_bytes
        self._lock = threading.Lock()
        self._keys: Dict[str, KeySlot] = {}
        self._dek_counter = 1
        self._store = KeyBlockStore(db_path)

        stored_blocks, active_by_usage = self._store.load_all()
        if stored_blocks:
            for key_id, block in stored_blocks.items():
                header = TR31Header.parse(block[:16])
                self._keys[key_id] = KeySlot(key_id=key_id, tr31_block=block, header=header)
                if key_id.startswith("dek-"):
                    try:
                        self._dek_counter = max(self._dek_counter, int(key_id.split("-")[1]))
                    except ValueError:
                        pass
            self.active_dek_id = active_by_usage.get("D0", next(k for k, v in self._keys.items() if v.header.key_usage == "D0"))
            self.active_mac_id = active_by_usage.get("M3", next(k for k, v in self._keys.items() if v.header.key_usage == "M3"))
            self.active_pin_id = active_by_usage.get("P0", next(k for k, v in self._keys.items() if v.header.key_usage == "P0"))
        else:
            # Provision initial separated working keys wrapped by KEK in TR-31 blocks
            self._provision_key("dek-01", os.urandom(32), "D0", "A", "B", "01", is_active=True)
            self._provision_key("mac-01", os.urandom(32), "M3", "H", "C", "01", is_active=True)
            self._provision_key("pin-01", os.urandom(32), "P0", "A", "B", "01", is_active=True)

            self.active_dek_id = "dek-01"
            self.active_mac_id = "mac-01"
            self.active_pin_id = "pin-01"

    def _provision_key(
        self,
        key_id: str,
        raw_key: bytes,
        usage: str,
        algorithm: str,
        mode: str,
        version: str,
        is_active: bool = False,
    ) -> KeySlot:
        block = wrap_key_tr31(
            kek=self._kek,
            target_key=raw_key,
            key_usage=usage,
            algorithm=algorithm,
            mode_of_use=mode,
            key_version=version,
            exportability="N",
        )
        header = TR31Header.parse(block[:16])
        slot = KeySlot(key_id=key_id, tr31_block=block, header=header)
        self._keys[key_id] = slot
        self._store.save_block(key_id, header, block, is_active=is_active)
        return slot

    def _unwrap(self, key_id: str, expected_usage: str) -> bytes:
        with self._lock:
            slot = self._keys.get(key_id)
            if slot is None:
                raise KeyError(f"Unknown key_id: {key_id}")
            _, raw_key = unwrap_key_tr31(self._kek, slot.tr31_block, expected_usage=expected_usage)
            return raw_key

    def get_dek(self, key_id: str | None = None) -> tuple[str, bytes]:
        target_id = key_id or self.active_dek_id
        return target_id, self._unwrap(target_id, expected_usage="D0")

    def rotate_dek(self) -> dict:
        with self._lock:
            self._dek_counter += 1
            version = f"{self._dek_counter % 100:02d}"
            new_id = f"dek-{self._dek_counter:02d}"
            slot = self._provision_key(new_id, os.urandom(32), "D0", "A", "B", version, is_active=True)
            self.active_dek_id = new_id
            return {
                "key_id": new_id,
                "key_usage": slot.header.key_usage,
                "key_version": slot.header.key_version,
                "tr31_header": slot.tr31_block[:16],
            }

    def import_tr31_block(self, key_id: str, tr31_block: str) -> dict:
        header, _ = unwrap_key_tr31(self._kek, tr31_block)
        if header.key_usage == "K0":
            raise TR31Error("Cannot import KEK (K0) into working key slots")
        with self._lock:
            slot = KeySlot(key_id=key_id, tr31_block=tr31_block, header=header)
            self._keys[key_id] = slot
            self._store.save_block(key_id, header, tr31_block, is_active=True)
            if header.key_usage == "D0":
                self.active_dek_id = key_id
            elif header.key_usage == "M3":
                self.active_mac_id = key_id
            elif header.key_usage == "P0":
                self.active_pin_id = key_id
        return {
            "key_id": key_id,
            "key_usage": header.key_usage,
            "algorithm": header.algorithm,
            "key_version": header.key_version,
            "tr31_header": tr31_block[:16],
        }

    def get_status(self) -> dict:
        with self._lock:
            return {
                "active_dek_id": self.active_dek_id,
                "active_mac_id": self.active_mac_id,
                "active_pin_id": self.active_pin_id,
                "keys": {
                    k: {
                        "key_usage": slot.header.key_usage,
                        "algorithm": slot.header.algorithm,
                        "mode_of_use": slot.header.mode_of_use,
                        "key_version": slot.header.key_version,
                        "tr31_header": slot.tr31_block[:16],
                    }
                    for k, slot in self._keys.items()
                },
            }

    def sign_mac(self, payload: bytes, mac_type: str = "DE64") -> tuple[str, str]:
        mac_key = self._unwrap(self.active_mac_id, expected_usage="M3")
        digest_hex = hmac.new(mac_key, payload, hashlib.sha256).hexdigest().upper()
        # Standard ISO 8583 DE 64 / DE 128 MAC is 64-bit (16 hex chars)
        mac_len = 16 if mac_type.upper() in {"DE64", "DE128"} else 16
        return digest_hex[:mac_len], self.active_mac_id

    def verify_mac(self, payload: bytes, mac_hex: str, mac_type: str = "DE64") -> bool:
        expected_mac, _ = self.sign_mac(payload, mac_type=mac_type)
        return hmac.compare_digest(expected_mac.upper(), mac_hex.strip().upper())

    @staticmethod
    def _format_iso0_pin_block(pin: str, pan: str) -> bytes:
        if not pin.isdigit() or not (4 <= len(pin) <= 12):
            raise ValueError("PIN must be 4 to 12 digits")
        if not pan.isdigit() or len(pan) < 13:
            raise ValueError("PAN must be at least 13 digits")

        pin_field_hex = f"0{len(pin):X}{pin}".ljust(16, "F")
        pan_12 = pan[-13:-1]
        pan_field_hex = f"0000{pan_12}"
        pin_int = int(pin_field_hex, 16)
        pan_int = int(pan_field_hex, 16)
        return (pin_int ^ pan_int).to_bytes(8, "big")

    def _compute_pvv(self, pin_key: bytes, pin: str, pan: str) -> str:
        pan_11 = pan[-12:-1]
        digest = hmac.new(pin_key, f"{pan_11}:{pin}".encode("ascii"), hashlib.sha256).digest()
        val = int.from_bytes(digest[:4], "big") % 10000
        return f"{val:04d}"

    def generate_pin_block(self, pin: str, pan: str) -> dict:
        pin_key = self._unwrap(self.active_pin_id, expected_usage="P0")
        clear_block = self._format_iso0_pin_block(pin, pan)
        nonce = os.urandom(12)
        aad = pan[-4:].encode("ascii")
        encrypted_block = AESGCM(pin_key).encrypt(nonce, clear_block, aad)
        pvv = self._compute_pvv(pin_key, pin, pan)
        return {
            "pin_block": (nonce + encrypted_block).hex().upper(),
            "pvv": pvv,
            "key_id": self.active_pin_id,
        }

    def verify_pin_block(
        self,
        pin_block_hex: str,
        pan: str,
        expected_pvv: str | None = None,
        pin: str | None = None,
    ) -> bool:
        pin_key = self._unwrap(self.active_pin_id, expected_usage="P0")
        try:
            raw = bytes.fromhex(pin_block_hex)
            if len(raw) < 20:
                return False
            nonce, ciphertext = raw[:12], raw[12:]
            clear_block = AESGCM(pin_key).decrypt(nonce, ciphertext, pan[-4:].encode("ascii"))
        except Exception:
            return False

        pan_12 = pan[-13:-1]
        pan_int = int(f"0000{pan_12}", 16)
        pin_field_int = int.from_bytes(clear_block, "big") ^ pan_int
        pin_field_hex = f"{pin_field_int:016X}"
        if not pin_field_hex.startswith("0"):
            return False
        pin_len = int(pin_field_hex[1], 16)
        if not (4 <= pin_len <= 12):
            return False
        extracted_pin = pin_field_hex[2 : 2 + pin_len]
        if not extracted_pin.isdigit():
            return False

        if pin is not None and not hmac.compare_digest(extracted_pin, pin):
            return False
        if expected_pvv is not None:
            computed_pvv = self._compute_pvv(pin_key, extracted_pin, pan)
            if not hmac.compare_digest(computed_pvv, expected_pvv):
                return False
        return True
