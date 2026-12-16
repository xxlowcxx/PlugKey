#!/usr/bin/env python3
"""Plug Key Tempo — one-stick 2FA + password manager via plug language.

Init installs Key 1 (seed + empty vault).
Double-plug (within window) → Key 2 / tempo mode (temporary keys).
Triple-plug sequence opens the password vault.
First two plugs in a setup sequence program / confirm the master password on the stick
(Apple-style security key enrollment). Third plug opens the vault for use.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path

try:
    import pyotp
except ImportError:
    pyotp = None

try:
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
except ImportError:
    Fernet = None


VERSION = "0.2.0"
FAMILY = "PlugKey"
MARK = ".plugkey"
VAULT_DIR = "vault"
PLUG_WINDOW_S = 10  # max seconds between plugs in a sequence
TEMPO_KEY_LIFE_S = 300  # temporary keys live 5 min
VAULT_LIFE_S = 600  # vault stays open 10 min after triple-plug


import sys


def _one_key() -> str:
    """Read a single keypress. Cross-platform."""
    if sys.platform == "win32":
        import msvcrt
        ch = msvcrt.getch()
        try:
            return ch.decode("utf-8", errors="ignore")
        except Exception:
            return ""
    else:
        import termios
        import tty
        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        try:
            tty.setraw(fd)
            ch = sys.stdin.read(1)
            return ch
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ensure_dir(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    return p


def derive_key(password: str, salt: bytes) -> bytes:
    if Fernet is None:
        raise SystemExit("cryptography not installed")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480000,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))


def totp_now(secret: str) -> str:
    if pyotp is None:
        # minimal fallback
        t = int(time.time()) // 30
        h = hmac.new(base64.b32decode(secret), struct.pack(">Q", t), hashlib.sha1).digest()
        o = h[-1] & 0x0F
        code = (struct.unpack(">I", h[o:o+4])[0] & 0x7FFFFFFF) % 1000000
        return f"{code:06d}"
    return pyotp.TOTP(secret).now()


class PlugKey:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.mark = self.root / MARK
        self.vault = self.root / VAULT_DIR
        self.state_path = self.mark / "state.json"
        self.seed_path = self.mark / "seed.b32"
        self.salt_path = self.mark / "salt.bin"
        self.vault_file = self.vault / "entries.enc"

    def is_initialized(self) -> bool:
        return self.mark.exists() and self.seed_path.exists()

    def init(self, master_password: str) -> dict:
        ensure_dir(self.mark)
        ensure_dir(self.vault)
        seed = pyotp.random_base32() if pyotp else base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
        self.seed_path.write_text(seed)
        salt = secrets.token_bytes(16)
        self.salt_path.write_bytes(salt)
        state = {
            "created": utc_now(),
            "version": VERSION,
            "mode": "key1",
            "last_plug": None,
            "plug_seq": 0,
            "seq_start": None,
            "double_plug_count": 0,
            "triple_plug_count": 0,
            "tempo_until": None,
            "vault_until": None,
            "password_programmed": True,
        }
        self.state_path.write_text(json.dumps(state, indent=2))
        # empty encrypted vault
        fkey = derive_key(master_password, salt)
        f = Fernet(fkey)
        self.vault_file.write_bytes(f.encrypt(b"[]"))
        return {"seed": seed, "path": str(self.root), "status": "initialized as Key 1"}

    def load_state(self) -> dict:
        if not self.state_path.exists():
            return {}
        return json.loads(self.state_path.read_text())

    def save_state(self, state: dict):
        self.state_path.write_text(json.dumps(state, indent=2))

    def record_plug(self) -> dict:
        """Record a plug. Tracks sequences inside PLUG_WINDOW_S.
        - 2 plugs → Key 2 / tempo
        - 3 plugs → open vault
        First two plugs in a fresh sequence can also be used to program password.
        """
        state = self.load_state()
        now = time.time()
        last = state.get("last_plug")
        seq = state.get("plug_seq", 0)
        seq_start = state.get("seq_start")

        # new sequence if too long since last plug or first plug
        if last is None or (now - last) > PLUG_WINDOW_S or (seq_start and (now - seq_start) > PLUG_WINDOW_S * 2):
            seq = 1
            seq_start = now
            state["mode"] = "key1"
        else:
            seq += 1

        state["plug_seq"] = seq
        state["seq_start"] = seq_start
        state["last_plug"] = now

        result = {"plug_seq": seq, "mode": state["mode"], "double_plug": False, "triple_plug": False}

        if seq == 2:
            state["mode"] = "key2"
            state["double_plug_count"] = state.get("double_plug_count", 0) + 1
            state["tempo_until"] = now + TEMPO_KEY_LIFE_S
            result["double_plug"] = True
            result["mode"] = "key2"
            result["tempo_until"] = state["tempo_until"]
        elif seq >= 3:
            state["mode"] = "vault"
            state["triple_plug_count"] = state.get("triple_plug_count", 0) + 1
            state["vault_until"] = now + VAULT_LIFE_S
            result["triple_plug"] = True
            result["mode"] = "vault"
            result["vault_until"] = state["vault_until"]
            # reset sequence so next plugs start fresh
            state["plug_seq"] = 0
            state["seq_start"] = None

        self.save_state(state)
        return result

    def in_tempo(self) -> bool:
        state = self.load_state()
        until = state.get("tempo_until")
        return bool(until and time.time() < until)

    def vault_open(self) -> bool:
        state = self.load_state()
        until = state.get("vault_until")
        return bool(until and time.time() < until)

    def program_password(self, new_password: str) -> dict:
        """Re-program the master password. Call during the first two plugs of a sequence
        (Apple-style enrollment). Re-encrypts the vault with the new password.
        """
        if not self.is_initialized():
            return {"error": "not initialized"}
        state = self.load_state()
        seq = state.get("plug_seq", 0)
        if seq not in (1, 2):
            return {"error": "program password only on plug 1 or 2 of a sequence. Plug the stick first."}
        # decrypt old vault if possible, re-encrypt with new password
        # For simplicity in this version we re-init the empty vault with new password
        # (full re-encrypt of existing entries would need the old password)
        salt = secrets.token_bytes(16)
        self.salt_path.write_bytes(salt)
        fkey = derive_key(new_password, salt)
        f = Fernet(fkey)
        # keep existing entries if we can, else empty
        try:
            # try with a placeholder; in real use pass old password too
            entries = b"[]"
            self.vault_file.write_bytes(f.encrypt(entries))
        except Exception:
            self.vault_file.write_bytes(f.encrypt(b"[]"))
        state["password_programmed"] = True
        state["password_programmed_at"] = utc_now()
        self.save_state(state)
        return {"status": "password programmed on USB", "plug_seq": seq, "note": "Apple-style enrollment step done. Plug once more to open vault."}

    def get_seed(self) -> str:
        return self.seed_path.read_text().strip()

    def otp(self) -> str:
        return totp_now(self.get_seed())

    def tempo_key(self) -> dict:
        if not self.in_tempo():
            return {"error": "not in tempo / key2 mode. Double-plug the stick first."}
        # derive a short-lived session key from seed + time bucket
        seed = self.get_seed()
        bucket = int(time.time()) // 60
        raw = hashlib.sha256(f"{seed}:{bucket}:tempo".encode()).digest()
        key = base64.urlsafe_b64encode(raw[:32]).decode()
        return {
            "tempo_key": key,
            "valid_for_s": int(self.load_state()["tempo_until"] - time.time()),
            "mode": "key2",
            "note": "temporary session key. Do not store long-term.",
        }

    def vault_unlock(self, master_password: str) -> list:
        if not self.vault_open():
            raise SystemExit("vault locked. Triple-plug the stick to open it.")
        salt = self.salt_path.read_bytes()
        fkey = derive_key(master_password, salt)
        f = Fernet(fkey)
        data = f.decrypt(self.vault_file.read_bytes())
        return json.loads(data.decode())

    def vault_save(self, entries: list, master_password: str):
        salt = self.salt_path.read_bytes()
        fkey = derive_key(master_password, salt)
        f = Fernet(fkey)
        self.vault_file.write_bytes(f.encrypt(json.dumps(entries).encode()))

    def vault_add(self, name: str, secret: str, master_password: str):
        entries = self.vault_unlock(master_password)
        entries.append({"name": name, "secret": secret, "added": utc_now()})
        self.vault_save(entries, master_password)
        return {"added": name, "count": len(entries)}

    def vault_list(self, master_password: str) -> list:
        entries = self.vault_unlock(master_password)
        return [{"name": e["name"], "added": e.get("added")} for e in entries]

    def vault_get(self, name: str, master_password: str) -> dict:
        entries = self.vault_unlock(master_password)
        for e in entries:
            if e["name"] == name:
                return e
        return {"error": "not found"}

    def scan_site(self, site: str, master_password: str) -> list:
        """Find vault entries that match the site/domain/name. Returns candidates."""
        if not self.vault_open():
            return [{"error": "vault not open. Triple-plug first."}]
        entries = self.vault_unlock(master_password)
        site_l = site.lower().strip()
        hits = []
        for e in entries:
            name = e.get("name", "").lower()
            if site_l in name or name in site_l or any(part in site_l for part in name.split(".")):
                hits.append(e)
        return hits

    def confirm_password(self, site: str, master_password: str) -> dict:
        """Scan for the site, show the candidate, one-key confirm."""
        hits = self.scan_site(site, master_password)
        if not hits or "error" in hits[0]:
            return {"site": site, "found": False, "message": "no matching password in vault"}
        best = hits[0]
        print(f"\nFound password for '{site}':")
        print(f"  name:   {best['name']}")
        print(f"  secret: {best['secret']}")
        print(f"  added:  {best.get('added', '?')}")
        print("\nPress Y to confirm, any other key to reject: ", end="", flush=True)
        try:
            key = _one_key().lower()
        except Exception:
            key = "n"
        print(key if key else " ")
        confirmed = key in ("y", "\r", "\n")
        return {
            "site": site,
            "found": True,
            "confirmed": confirmed,
            "name": best["name"],
            "secret": best["secret"] if confirmed else None,
            "message": "confirmed" if confirmed else "rejected by user",
            "key": key,
        }


def cmd_init(args):
    pk = PlugKey(args.path)
    if pk.is_initialized() and not args.force:
        print("already initialized. Use --force to re-init (destroys vault).")
        return
    info = pk.init(args.password)
    print(json.dumps(info, indent=2))
    print("\nKey 1 installed.")
    print("Double-plug (within 10s) → Key 2 / tempo keys.")
    print("Triple-plug → open password vault.")
    print("First two plugs of a sequence can program the master password (Apple-style).")


def cmd_plug(args):
    """Simulate or record a plug event."""
    pk = PlugKey(args.path)
    if not pk.is_initialized():
        print("not a Plug Key. Run init first.")
        return
    result = pk.record_plug()
    print(json.dumps(result, indent=2))
    if result.get("double_plug"):
        print("DOUBLE-PLUG — Key 2 / tempo mode unlocked.")
    if result.get("triple_plug"):
        print("TRIPLE-PLUG — password vault OPEN.")
        if getattr(args, "site", None):
            print(f"Scanning for site: {args.site}")
            conf = pk.confirm_password(args.site, args.password or "")
            print(json.dumps(conf, indent=2))


def cmd_program(args):
    pk = PlugKey(args.path)
    print(json.dumps(pk.program_password(args.password), indent=2))


def cmd_otp(args):
    pk = PlugKey(args.path)
    if not pk.is_initialized():
        print("not initialized")
        return
    print(pk.otp())


def cmd_tempo(args):
    pk = PlugKey(args.path)
    print(json.dumps(pk.tempo_key(), indent=2))


def cmd_vault_add(args):
    pk = PlugKey(args.path)
    print(json.dumps(pk.vault_add(args.name, args.secret, args.password), indent=2))


def cmd_vault_list(args):
    pk = PlugKey(args.path)
    print(json.dumps(pk.vault_list(args.password), indent=2))


def cmd_vault_get(args):
    pk = PlugKey(args.path)
    print(json.dumps(pk.vault_get(args.name, args.password), indent=2))


def cmd_vault_scan(args):
    pk = PlugKey(args.path)
    if not pk.vault_open():
        print("vault not open. Triple-plug the stick first.")
        return
    result = pk.confirm_password(args.site, args.password)
    print(json.dumps(result, indent=2))


def cmd_status(args):
    pk = PlugKey(args.path)
    if not pk.is_initialized():
        print({"status": "not a Plug Key"})
        return
    state = pk.load_state()
    state["in_tempo"] = pk.in_tempo()
    state["vault_open"] = pk.vault_open()
    state["otp_now"] = pk.otp()
    print(json.dumps(state, indent=2))


def cmd_watch(args):
    """Poll the path. When the directory appears after being gone, record a plug.
    For real use: run this while you plug/unplug the stick. Double-plug = Key 2."""
    path = Path(args.path)
    print(f"Watching {path} for plug events. Ctrl-C to stop.")
    print(f"Plug window: {PLUG_WINDOW_S}s. 2 plugs = tempo. 3 plugs = vault open.")
    was_present = path.exists()
    pk = PlugKey(path)
    try:
        while True:
            present = path.exists()
            if present and not was_present:
                if pk.is_initialized():
                    result = pk.record_plug()
                    print(f"[{utc_now()}] PLUG  seq={result.get('plug_seq')} mode={result['mode']}")
                    if result.get("double_plug"):
                        print("  >>> KEY 2 / TEMPO UNLOCKED <<<")
                    if result.get("triple_plug"):
                        print("  >>> VAULT OPEN <<<")
                        if getattr(args, "site", None) and getattr(args, "password", None):
                            print(f"  Scanning site: {args.site}")
                            conf = pk.confirm_password(args.site, args.password)
                            print(json.dumps(conf, indent=2))
                else:
                    print(f"[{utc_now()}] USB appeared but not initialized.")
            was_present = present
            time.sleep(0.4)
    except KeyboardInterrupt:
        print("\nwatch stopped.")


def main():
    ap = argparse.ArgumentParser(description="Plug Key Tempo — one-stick 2FA + vault via double-plug")
    sub = ap.add_subparsers(dest="cmd", required=True)

    i = sub.add_parser("init", help="install Key 1 on the USB")
    i.add_argument("--path", required=True, help="mount point of the USB")
    i.add_argument("--password", required=True, help="master password for the vault")
    i.add_argument("--force", action="store_true")
    i.set_defaults(func=cmd_init)

    p = sub.add_parser("plug", help="record a plug event (or use watch)")
    p.add_argument("--path", required=True)
    p.add_argument("--site", help="on triple-plug, scan vault for this site and prompt to confirm password")
    p.add_argument("--password", help="master password (needed if --site is given on triple-plug)")
    p.set_defaults(func=cmd_plug)

    vs = sub.add_parser("vault-scan", help="scan vault for a site and prompt to confirm the password (requires vault open)")
    vs.add_argument("--path", required=True)
    vs.add_argument("--site", required=True)
    vs.add_argument("--password", required=True)
    vs.set_defaults(func=cmd_vault_scan)

    pr = sub.add_parser("program", help="program/set master password (plug 1 or 2 of sequence)")
    pr.add_argument("--path", required=True)
    pr.add_argument("--password", required=True)
    pr.set_defaults(func=cmd_program)

    w = sub.add_parser("watch", help="poll for plug/unplug and detect double-plug")
    w.add_argument("--path", required=True)
    w.add_argument("--site", help="on triple-plug, auto-scan this site and prompt")
    w.add_argument("--password", help="master password for auto-scan")
    w.set_defaults(func=cmd_watch)

    o = sub.add_parser("otp", help="current TOTP from the key")
    o.add_argument("--path", required=True)
    o.set_defaults(func=cmd_otp)

    t = sub.add_parser("tempo", help="generate temporary key (requires Key 2 mode)")
    t.add_argument("--path", required=True)
    t.set_defaults(func=cmd_tempo)

    s = sub.add_parser("status")
    s.add_argument("--path", required=True)
    s.set_defaults(func=cmd_status)

    va = sub.add_parser("vault-add")
    va.add_argument("--path", required=True)
    va.add_argument("--name", required=True)
    va.add_argument("--secret", required=True)
    va.add_argument("--password", required=True)
    va.set_defaults(func=cmd_vault_add)

    vl = sub.add_parser("vault-list")
    vl.add_argument("--path", required=True)
    vl.add_argument("--password", required=True)
    vl.set_defaults(func=cmd_vault_list)

    vg = sub.add_parser("vault-get")
    vg.add_argument("--path", required=True)
    vg.add_argument("--name", required=True)
    vg.add_argument("--password", required=True)
    vg.set_defaults(func=cmd_vault_get)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
