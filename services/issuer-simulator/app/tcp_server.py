"""Asyncio binary TCP/TLS (mTLS) server on :8583 for ISO 8583 frames."""

from __future__ import annotations

import asyncio
import logging
import ssl
import struct

from app.iso8583 import ISO8583Error
from app.processor import IssuerProcessor

logger = logging.getLogger("issuer-simulator.tcp")


def build_server_ssl_context(cert_file: str, key_file: str, ca_file: str) -> ssl.SSLContext:
    """Create strict mTLS TLS 1.3 server context requiring valid client certificate."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
    ctx.load_verify_locations(cafile=ca_file)
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


class ISO8583TCPServer:
    """Asyncio TCP/mTLS server handling strictly 2-byte big-endian (!H) length-prefixed ISO 8583 frames."""

    def __init__(
        self,
        processor: IssuerProcessor,
        host: str = "0.0.0.0",
        port: int = 8583,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._processor = processor
        self._host = host
        self._port = port
        self._ssl_context = ssl_context
        self._server: asyncio.AbstractServer | None = None

    @property
    def bound_port(self) -> int:
        if self._server and self._server.sockets:
            return int(self._server.sockets[0].getsockname()[1])
        return self._port

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_client,
            self._host,
            self._port,
            ssl=self._ssl_context,
        )
        mode = "mTLS" if self._ssl_context is not None else "TCP"
        logger.info("ISO 8583 %s switch listening on %s:%d", mode, self._host, self.bound_port)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
            logger.info("ISO 8583 TCP/mTLS switch stopped")

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        try:
            while True:
                header = await reader.read(2)
                if not header or len(header) < 2:
                    break

                (frame_len,) = struct.unpack("!H", header)
                if frame_len == 0 or frame_len > 16384:
                    logger.warning("Invalid ISO 8583 frame length %d from %s", frame_len, peer)
                    break
                raw_frame = await reader.readexactly(frame_len)

                try:
                    response_frame = await self._processor.process_frame(raw_frame)
                except ISO8583Error as exc:
                    logger.warning("Malformed ISO 8583 frame from %s: %s", peer, exc)
                    break

                writer.write(struct.pack("!H", len(response_frame)) + response_frame)
                await writer.drain()
        except asyncio.IncompleteReadError:
            pass
        except Exception as exc:
            logger.exception("Unexpected error handling client %s: %s", peer, exc)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
