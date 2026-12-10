#!/usr/bin/env python3
import argparse
import asyncio
import base64
import json
import ssl
import struct

MAX_FRAME = 1024 * 1024
CHUNK = 48 * 1024

def pack(obj):
    raw = json.dumps(obj, separators=(",", ":")).encode()
    if len(raw) > MAX_FRAME:
        raise ValueError("frame too large")
    return struct.pack("!I", len(raw)) + raw

async def read_frame(reader):
    size = struct.unpack("!I", await reader.readexactly(4))[0]
    if size > MAX_FRAME:
        raise ValueError("frame too large")
    return json.loads((await reader.readexactly(size)).decode())

class Client:
    def __init__(self, args):
        self.args = args
        self.writer = None
        self.write_lock = asyncio.Lock()
        self.tasks = set()

    async def send(self, obj):
        async with self.write_lock:
            self.writer.write(pack(obj))
            await self.writer.drain()

    async def serve_one(self, msg):
        rid = msg["id"]
        try:
            method = msg.get("method")
            target = msg.get("target", "/")
            if method not in ("GET", "HEAD") or not target.startswith("/"):
                raise ValueError("unsupported request")
            reader, writer = await asyncio.open_connection(self.args.local_host, self.args.local_port)
            # Preserve the original request line and headers, but force close so
            # each tunneled request maps to a bounded local response.
            original = msg.get("headers", "")
            lines = original.split("\r\n")
            if not lines:
                raise ValueError("missing request")
            clean = [lines[0]]
            for line in lines[1:]:
                if not line:
                    continue
                if line.lower().startswith(("connection:", "proxy-connection:", "transfer-encoding:")):
                    continue
                clean.append(line)
            clean.append("Connection: close")
            writer.write(("\r\n".join(clean) + "\r\n\r\n").encode("iso-8859-1"))
            await writer.drain()
            while True:
                data = await reader.read(CHUNK)
                if not data:
                    break
                await self.send({"type": "DATA", "id": rid, "data": base64.b64encode(data).decode("ascii")})
            writer.close()
            await writer.wait_closed()
            await self.send({"type": "END", "id": rid})
        except Exception as exc:
            try:
                await self.send({"type": "ERROR", "id": rid, "error": str(exc)[:300]})
            except Exception:
                pass

    async def run(self):
        ctx = ssl.create_default_context()
        if self.args.ca:
            ctx.load_verify_locations(self.args.ca)
        if self.args.insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        while True:
            try:
                reader, self.writer = await asyncio.open_connection(
                    self.args.relay, self.args.control_port, ssl=ctx,
                    server_hostname=None if self.args.insecure else self.args.relay
                )
                await self.send({"type": "HELLO", "token": self.args.token})
                reply = await read_frame(reader)
                if reply.get("type") != "AUTH_OK":
                    raise ConnectionError(f"relay rejected client: {reply.get('type')}")
                print("Connected to relay; waiting for public requests", flush=True)
                while True:
                    msg = await read_frame(reader)
                    if msg.get("type") == "OPEN":
                        task = asyncio.create_task(self.serve_one(msg))
                        self.tasks.add(task)
                        task.add_done_callback(self.tasks.discard)
            except (OSError, asyncio.IncompleteReadError, ConnectionError, ssl.SSLError, ValueError) as exc:
                print(f"Tunnel disconnected: {exc}; retrying in 3 seconds", flush=True)
                if self.writer:
                    self.writer.close()
                    try:
                        await self.writer.wait_closed()
                    except Exception:
                        pass
                    self.writer = None
                await asyncio.sleep(3)

def main():
    p = argparse.ArgumentParser(description="Android/Termux reverse tunnel client")
    p.add_argument("--relay", required=True)
    p.add_argument("--control-port", type=int, default=8443)
    p.add_argument("--token", required=True)
    p.add_argument("--local-host", default="127.0.0.1")
    p.add_argument("--local-port", type=int, default=8091)
    p.add_argument("--ca")
    p.add_argument("--insecure", action="store_true", help="disable TLS verification; testing only")
    a = p.parse_args()
    if len(a.token) < 24:
        p.error("token must be at least 24 characters")
    try:
        asyncio.run(Client(a).run())
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()
