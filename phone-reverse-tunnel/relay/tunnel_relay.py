#!/usr/bin/env python3
import argparse
import asyncio
import json
import secrets
import ssl
import struct
from urllib.parse import urlsplit

MAX_FRAME = 1024 * 1024
MAX_HEADER = 64 * 1024

def pack(obj):
    data = json.dumps(obj, separators=(",", ":")).encode()
    if len(data) > MAX_FRAME:
        raise ValueError("frame too large")
    return struct.pack("!I", len(data)) + data

async def read_frame(reader):
    raw = await reader.readexactly(4)
    size = struct.unpack("!I", raw)[0]
    if size > MAX_FRAME:
        raise ValueError("frame too large")
    return json.loads((await reader.readexactly(size)).decode())

class Relay:
    def __init__(self, token):
        self.token = token
        self.control_writer = None
        self.write_lock = asyncio.Lock()
        self.pending = {}
        self.control_ready = asyncio.Event()
        self.request_lock = asyncio.Lock()

    async def send_control(self, obj):
        async with self.write_lock:
            if self.control_writer is None:
                raise ConnectionError("phone is disconnected")
            self.control_writer.write(pack(obj))
            await self.control_writer.drain()

    async def control(self, reader, writer):
        try:
            hello = await asyncio.wait_for(read_frame(reader), 15)
            supplied = hello.get("token", "") if isinstance(hello, dict) else ""
            if hello.get("type") != "HELLO" or not secrets.compare_digest(str(supplied), self.token):
                writer.write(pack({"type": "AUTH_FAIL"}))
                await writer.drain()
                return
            if self.control_writer is not None:
                writer.write(pack({"type": "BUSY"}))
                await writer.drain()
                return
            self.control_writer = writer
            self.control_ready.set()
            writer.write(pack({"type": "AUTH_OK"}))
            await writer.drain()

            # This is the sole reader for the control stream. It routes frames
            # to waiting public requests; no second coroutine reads this stream.
            while True:
                msg = await read_frame(reader)
                rid = msg.get("id")
                queue = self.pending.get(rid)
                if queue is not None:
                    await queue.put(msg)
        except (asyncio.IncompleteReadError, ConnectionError, asyncio.CancelledError):
            pass
        except Exception as exc:
            print(f"control error: {exc}", flush=True)
        finally:
            if self.control_writer is writer:
                self.control_writer = None
                self.control_ready.clear()
                for queue in list(self.pending.values()):
                    await queue.put({"type": "ERROR", "error": "phone disconnected"})
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def public(self, reader, writer):
        try:
            header = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
            if len(header) > MAX_HEADER:
                raise ValueError("request headers too large")
            first = header.split(b"\r\n", 1)[0].decode("ascii", "replace")
            parts = first.split()
            if len(parts) != 3 or parts[0] not in ("GET", "HEAD"):
                writer.write(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                return
            if not await self.wait_for_phone(10):
                writer.write(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 19\r\n\r\nPhone disconnected")
                await writer.drain()
                return

            async with self.request_lock:
                rid = secrets.token_hex(12)
                queue = asyncio.Queue()
                self.pending[rid] = queue
                await self.send_control({
                    "type": "OPEN", "id": rid,
                    "method": parts[0], "target": parts[1],
                    "version": parts[2], "headers": header.decode("iso-8859-1")
                })
                while True:
                    msg = await asyncio.wait_for(queue.get(), 60)
                    kind = msg.get("type")
                    if kind == "DATA":
                        data = msg.get("data", "")
                        import base64
                        writer.write(base64.b64decode(data, validate=True))
                        await writer.drain()
                    elif kind == "END":
                        break
                    elif kind == "ERROR":
                        raise ConnectionError(msg.get("error", "tunnel error"))
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, ValueError) as exc:
            try:
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
            except Exception:
                pass
            if str(exc):
                print(f"public request: {exc}", flush=True)
        finally:
            if 'rid' in locals():
                self.pending.pop(rid, None)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def wait_for_phone(self, seconds):
        try:
            await asyncio.wait_for(self.control_ready.wait(), seconds)
            return self.control_writer is not None
        except asyncio.TimeoutError:
            return False

async def main_async(args):
    relay = Relay(args.token)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(args.cert, args.key)
    control_server = await asyncio.start_server(relay.control, args.control_host, args.control_port, ssl=ctx)
    public_server = await asyncio.start_server(relay.public, args.public_host, args.public_port, ssl=ctx)
    print(f"Public HTTPS listening on {args.public_host}:{args.public_port}", flush=True)
    print(f"Phone control TLS listening on {args.control_host}:{args.control_port}", flush=True)
    async with control_server, public_server:
        await asyncio.gather(control_server.serve_forever(), public_server.serve_forever())

def main():
    p = argparse.ArgumentParser(description="TLS reverse tunnel relay")
    p.add_argument("--token", required=True)
    p.add_argument("--cert", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--public-host", default="0.0.0.0")
    p.add_argument("--public-port", type=int, default=443)
    p.add_argument("--control-host", default="0.0.0.0")
    p.add_argument("--control-port", type=int, default=8443)
    a = p.parse_args()
    if len(a.token) < 24:
        p.error("token must be at least 24 characters")
    try:
        asyncio.run(main_async(a))
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()
