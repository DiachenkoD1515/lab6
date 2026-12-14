import argparse
import asyncio
import hmac
import json
import ssl
import sys


def make_ssl_context(ca: str, cert: str = None, key: str = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if cert and key:
        ctx.load_cert_chain(certfile=cert, keyfile=key)
    return ctx


async def run(args):
    ctx = make_ssl_context(args.ca, args.cert, args.key)
    reader, writer = await asyncio.open_connection(
        args.host, args.port, ssl=ctx, server_hostname=args.server_name
    )
    sslobj = writer.get_extra_info("ssl_object")
    print("TLS:", sslobj.version(), sslobj.cipher()[0])

    async def send(obj: dict):
        writer.write((json.dumps(obj) + "\n").encode("utf-8"))
        await writer.drain()

    async def recv() -> dict:
        line = await reader.readline()
        return json.loads(line.decode("utf-8")) if line else {}

    # 1) AUTH
    await send({"op": "auth", "username": args.user, "password": args.password})
    r = await recv()
    if not r.get("ok"):
        print("AUTH FAIL:", r)
        writer.close()
        await writer.wait_closed()
        sys.exit(1)

    token = r["token"]
    hmac_key = bytes.fromhex(r["hmac_key"])
    print(f"AUTH OK (token={token[:8]}..., expires_in={r.get('expires_in')}s)")

    # 2) DATA
    payload = args.msg
    tag = hmac.new(hmac_key, payload.encode("utf-8"), "sha256").hexdigest()
    if args.tamper_hmac:
        tag = "00" * 32
    send_token = "invalid_token_demo" if args.bad_token else token

    await send({"op": "data", "token": send_token, "payload": payload, "hmac": tag})
    r = await recv()
    print("RESP:", r)

    await send({"op": "quit"})
    writer.close()
    await writer.wait_closed()
    if not r.get("ok"):
        sys.exit(1)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="TLS Client-Server Demo (Client)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--server-name", default="localhost")
    ap.add_argument("--ca", required=True)
    ap.add_argument("--cert")
    ap.add_argument("--key")
    ap.add_argument("--user", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--msg", default="hello TLS")
    ap.add_argument("--tamper-hmac", action="store_true", help="Send corrupted HMAC for negative test")
    ap.add_argument("--bad-token", action="store_true", help="Send invalid session token for negative test")
    args = ap.parse_args()
    asyncio.run(run(args))
