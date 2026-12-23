#!/usr/bin/env python3
"""Minimal QUIC hq-interop server using aioquic for ngtcp2 interop CI."""

import argparse
import asyncio
import signal
import sys

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import StreamDataReceived


class HqInteropProtocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._buffers: dict[int, bytearray] = {}

    def quic_event_received(self, event) -> None:
        if isinstance(event, StreamDataReceived):
            buf = self._buffers.setdefault(event.stream_id, bytearray())
            buf.extend(event.data)
            if event.end_stream or b"\n" in buf:
                body = b"hello from aioquic hq-interop\n"
                self._quic.send_stream_data(event.stream_id, body, end_stream=True)
                self.transmit()
                self._buffers.pop(event.stream_id, None)


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=4433)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    args = parser.parse_args()

    config = QuicConfiguration(alpn_protocols=["hq-interop"], is_client=False)
    config.load_cert_chain(args.cert, args.key)

    server = await serve(
        args.host,
        args.port,
        configuration=config,
        create_protocol=HqInteropProtocol,
    )
    print(f"READY {args.host}:{args.port}", flush=True)

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)

    try:
        await stop.wait()
    finally:
        server.close()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
