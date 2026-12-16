# Plug Key

**One USB. Multiple identities. Spoken with your hands.**

Plug Key is a physical presence key. The stick does not carry a special chip. The *language* of how you insert, remove, and time the plugs is the signal. One stick can present more than one identity and open more than one service because the host sees the cadence, not a file.

Owner: LowC (Carlos Rodrigues) / Toolaid  
Language: [IPP](https://github.com/xxlowcxx/IPP) (Independent Plug Protocol) — its own identity, separate from this hardware.

---

## What it does (the working version)

| Plug sequence | What it unlocks | Lifetime |
|---------------|-----------------|----------|
| **1 plug** | Key 1 present. You can program / set the master password (Apple-style enrollment). | — |
| **2 plugs** (within 10 s) | Key 2 / tempo mode. Temporary session keys. | ~5 min |
| **3 plugs** | Password vault opens. Optional site scan + one-key confirm. | ~10 min |
| **Recovery cadence** | Deliberate longer sequence for R (revival) / X (emergency) modes. Documented in `docs/RECOVERY.md`. Not triggered by normal 1/2/3 use. | Operator-defined |

Daily essential services stay on the simple 1 / 2 / 3 plugs. Recovery is a longer, intentional cadence so you never open a rescue path by accident.

## Install on a USB right now

1. Copy `plugkey.py` and `requirements.txt` onto the USB stick.
2. On the host machine:
   ```bash
   pip install -r requirements.txt
   python3 plugkey.py init --path /media/your-usb --password "your-master"
   ```
3. Watch for plugs:
   ```bash
   python3 plugkey.py watch --path /media/your-usb
   ```
   Double-plug within 10 s → tempo. Triple-plug → vault open.
4. Site scan + one-key confirm (after vault is open):
   ```bash
   python3 plugkey.py vault-scan --path /media/your-usb --site github.com --password "your-master"
   ```
   Press **Y** (or Enter) to confirm the found password. Any other key rejects it.

Works on Windows, Linux, and macOS. Point `--path` at the drive letter or mount point.

## Recovery / rescue language

The recovery packet is part of this project. See `docs/RECOVERY.md`.

- **R mode** — revival: known-good local profile, trusted store, rescue shell.
- **X mode** — emergency: keep network dark, local recovery only.
- The decoder of a recovery cadence should not be a compromised desktop. Prefer early-boot, a tiny watcher, or an isolated environment.
- Exact operational timings stay operator-local (not in git).

## Project status

This is the revamped, working Plug Key. Earlier drawing-board notes lived in the old PlugKey-IPP repo. Those notes pointed here and at IPP. The language stays in its own repo. The hardware + the runnable tool live here.

## Quick commands

```bash
python3 plugkey.py init --path /media/usb --password "master"
python3 plugkey.py plug --path /media/usb          # record one plug
python3 plugkey.py program --path /media/usb --password "new"   # on plug 1 or 2
python3 plugkey.py otp --path /media/usb
python3 plugkey.py tempo --path /media/usb
python3 plugkey.py vault-add --path /media/usb --name site --secret "pw" --password "master"
python3 plugkey.py status --path /media/usb
```

## Philosophy

A physical insertion is not a setting a program can mute. The stick is ordinary. The language is the key.  
IPP defines the language. Plug Key is the device that speaks it.
