# Recovery / Rescue Packet

This is the recovery language packet for Plug Key. It belongs to this project. The language itself (IPP) stays in its own repo.

## Why recovery works when passwords fail

- A stolen disk image does not include your hands.
- An offline box still sees USB attach and detach.
- A compromised userspace can lie about files. It has a harder time forging a live cadence if the interpreter sits below it.

## Modes

| Mode | Meaning | How it is spoken |
|------|---------|------------------|
| A | First identity / mint | First seat of the stick |
| B | Second identity | DOUBLE flip (remove + immediate reseat) |
| R | Revival | Deliberate longer cadence. Opens known-good local profile, trusted store, or rescue shell on a machine you own. |
| X | Emergency | Deliberate cadence. Keeps network dark. Local recovery only. |

Normal daily use (program password, tempo keys, vault open) uses the short 1 / 2 / 3 plug sequences. Recovery cadences are longer and intentional so they are not triggered by accident.

## Decoder rule

The judge of a recovery cadence must not be a compromised OS. Prefer:

- early-boot listener
- tiny watcher on the key
- isolated rescue environment

A sick desktop may log USB events. It does not get to decide if revival opens.

## Implementation note

The current `plugkey.py` implements the daily 1 / 2 / 3 services. Recovery cadences are defined here and can be added as additional sequence matchers. Exact timings remain operator-local and are not stored in this repository.

Bind recovery modes only to machines you own. This is not a remote exploit tool.
