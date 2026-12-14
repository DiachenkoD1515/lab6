import argparse
import asyncio
import hashlib
import hmac
import json
import os
import secrets
import ssl
import time
from typing import Dict, Tuple

LOG_DIR = "logs"
os.makedirs(LOG_DIR, exist_ok=True)
LOG_FILE = os.path.join(LOG_DIR, "server.jsonl")

with open("users.json", "r", encoding="utf-8") as f:
    USERS: Dict[str, str] = json.load(f)

TOKEN_TTL_SEC = 300
MAX_FAILS = 5
LOCKOUT_SEC = 30

# token -> (username, expires_at, session_hmac_key)
TOKENS: Dict[str, Tuple[str, float, bytes]] = {}
# (ip, user) -> [fail_count, locked_until]
FAIL_TRACKER: Dict[Tuple[str, str], list] = {}


def log(event: str, **kw):
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event}
    rec.update(kw)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def verify_password(password: str, stored_hash: str) -> bool:
    if stored_hash.startswith("$2"):
        import bcrypt
        return bcrypt.checkpw(password.encode("utf-8"), stored_hash.encode("utf-8"))
    if stored_hash.startswith("pbkdf2_sha256$"):
        _, iters_s, salt_hex, dk_hex = stored_hash.split("$", 3)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iters_s))
        return hmac.compare_digest(dk.hex(), dk_hex)
    return False


def make_ssl_context(cert: str, key: str, ca: str = None, require_client_cert: bool = False) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=cert, keyfile=key)
    if ca:
        ctx.load_verify_locations(cafile=ca)
    if require_client_cert:
        ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    peer = writer.get_extra_info("peername")
    peer_ip = peer[0] if isinstance(peer, tuple) else str(peer)
    sslobj = writer.get_extra_info("ssl_object")
    cipher = sslobj.cipher() if sslobj else None
    version = sslobj.version() if sslobj else None
    log("tls.handshake", peer=str(peer), tls_version=version, cipher=cipher[0] if cipher else None)

    async def send(obj: dict):
        writer.write((json.dumps(obj) + "\n").encode("utf-8"))
        await writer.drain()

    try:
        # 1) AUTH
        line = await reader.readline()
        if not line:
            return
        msg = json.loads(line.decode("utf-8"))
        if msg.get("op") != "auth":
            await send({"ok": False, "err": "first_message_must_be_auth"})
            log("auth.fail", peer=str(peer), reason="no_auth_message")
            return

        user = msg.get("username", "")
        pwd = msg.get("password", "")
        key_track = (peer_ip, user)
        now = time.time()
        st = FAIL_TRACKER.get(key_track, [0, 0.0])
        if st[1] > now:
            await send({"ok": False, "err": "account_temporarily_locked"})
            log("auth.locked", peer=str(peer), user=user, retry_after=round(st[1] - now, 1))
            return

        stored = USERS.get(user)
        if not stored or not verify_password(pwd, stored):
            st[0] += 1
            if st[0] >= MAX_FAILS:
                st[1] = now + LOCKOUT_SEC
                st[0] = 0
                FAIL_TRACKER[key_track] = st
                await send({"ok": False, "err": "too_many_attempts_locked"})
                log("auth.locked", peer=str(peer), user=user, reason="max_fails_reached")
            else:
                FAIL_TRACKER[key_track] = st
                await send({"ok": False, "err": "invalid_credentials"})
                log("auth.fail", peer=str(peer), user=user, reason="invalid_credentials")
            return

        FAIL_TRACKER.pop(key_track, None)
        token = secrets.token_hex(16)
        session_hmac_key = secrets.token_bytes(32)
        TOKENS[token] = (user, now + TOKEN_TTL_SEC, session_hmac_key)
        await send({
            "ok": True,
            "token": token,
            "hmac_key": session_hmac_key.hex(),
            "expires_in": TOKEN_TTL_SEC,
            "tls": {"version": version, "cipher": cipher[0] if cipher else None},
        })
        log("auth.ok", peer=str(peer), user=user)

        # 2) DATA (with app-level HMAC)
        while not reader.at_eof():
            line = await reader.readline()
            if not line:
                break
            try:
                msg = json.loads(line.decode("utf-8"))
            except Exception:
                await send({"ok": False, "err": "bad_json"})
                continue

            if msg.get("op") == "quit":
                await send({"ok": True, "bye": True})
                break

            if msg.get("op") != "data":
                await send({"ok": False, "err": "unsupported_op"})
                continue

            tok = msg.get("token", "")
            sess = TOKENS.get(tok)
            if not sess or sess[1] < time.time():
                if sess:
                    TOKENS.pop(tok, None)
                await send({"ok": False, "err": "invalid_or_expired_token"})
                log("data.invalid_token", peer=str(peer))
                continue

            sess_user, _, sess_hmac_key = sess
            payload = msg.get("payload", "")
            try:
                tag = bytes.fromhex(msg.get("hmac", ""))
            except ValueError:
                tag = b""
            expected = hmac.new(sess_hmac_key, payload.encode("utf-8"), "sha256").digest()
            if not hmac.compare_digest(expected, tag):
                await send({"ok": False, "err": "bad_hmac"})
                log("data.bad_hmac", peer=str(peer), user=sess_user)
                continue

            resp = {"ok": True, "echo": payload}
            resp["hmac"] = hmac.new(sess_hmac_key, payload.encode("utf-8"), "sha256").hexdigest()
            await send(resp)
            log("data.ok", peer=str(peer), user=sess_user, bytes=len(payload.encode("utf-8")))
    except Exception as e:
        log("conn.error", peer=str(peer), err=f"{type(e).__name__}: {e}")
    finally:
        writer.close()
        await writer.wait_closed()
        log("conn.closed", peer=str(peer))


async def main():
    ap = argparse.ArgumentParser(description="TLS Client-Server Demo (Server)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--ca", required=False)
    ap.add_argument("--require-client-cert", action="store_true")
    args = ap.parse_args()

    ctx = make_ssl_context(args.cert, args.key, args.ca, args.require_client_cert)
    srv = await asyncio.start_server(handle, args.host, args.port, ssl=ctx)
    addr = ", ".join(str(s.getsockname()) for s in srv.sockets)
    print(f"TLS server listening on {addr}", flush=True)
    async with srv:
        await srv.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
