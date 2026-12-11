"""Asyncio binary TCP server on :8583 for ISO 8583 frames."""

from __future__ import annotations

import asyncio
import logging
import struct

from app.iso8583 import ISO8583Error, SUPPORTED_REQUEST_MTIS
from app.processor import IssuerProcessor

logger = logging.getLogger("issuer-simulator.tcp")


class ISO8583TCPServer:
    """Asyncio TCP server handling length-prefixed (2-byte big-endian) or raw ISO 8583 frames."""

    def __init__(self, processor: IssuerProcessor, host: str = "0.0.0.0", port: int = 8583) -> None:
        self._processor = processor
        self._host = host
        self._port = port
        self._server: asyncio.AbstractServer | None = None

    @property
    def bound_port(self) -> int:
        if self._server and self._server.sockets:
            return int(self._server.sockets[0].getsockname()[1])
        return self._port

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_client, self._host, self._port)
        logger.info("ISO 8583 TCP switch listening on %s:%d", self._host, self.bound_port)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
            logger.info("ISO 8583 TCP switch stopped")

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        try:
            while True:
                header = await reader.read(2)
                if not header:
                    break
                if len(header) < 2:
                    break

                # Detect unprefixed raw MTI (e.g. b"0200", b"0800", b"0420") vs 2-byte !H length prefix
                is_raw = False
                if header in (b"02", b"08", b"04"):
                    next_two = await reader.readexactly(2)
                    candidate_mti = (header + next_two).decode("ascii", errors="ignore")
                    if candidate_mti in SUPPORTED_REQUEST_MTIS:
                        is_raw = True
                        rest = await reader.read(4096)
                        raw_frame = header + next_two + rest
                    else:
                        # Not a raw MTI; unlikely, treat as error
                        break
                else:
                    (frame_len,) = struct.unpack("!H", header)
                    if frame_len == 0 or frame_len > 16384:
                        logger.warning("Invalid TCP frame length %d from %s", frame_len, peer)
                        break
                    raw_frame = await reader.readexactly(frame_len)

                try:
                    response_frame = await self._processor.process_frame(raw_frame)
                except ISO8583Error as exc:
                    logger.warning("Malformed ISO 8583 frame from %s: %s", peer, exc)
                    break

                if is_raw:
                    writer.write(response_frame)
                else:
                    writer.write(struct.pack("!H", len(response_frame)) + response_frame)
                await writer.drain()

                if is_raw:
                    break
        except asyncio.IncompleteReadError:
            pass
        except Exception as exc:
            logger.exception("Unexpected error handling TCP client %s: %s", peer, exc)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
