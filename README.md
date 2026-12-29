# NeuroStim-III Black-Box (`NS3-FW24`)

[![CI](https://github.com/Gabry022003/neurostim_ctf/actions/workflows/verify.yml/badge.svg)](https://github.com/Gabry022003/neurostim_ctf/actions/workflows/verify.yml)
[![Event](https://img.shields.io/badge/CTF-HackDMI%20CTF%202026-1F4E5F)](https://web.dmi.unict.it/it/avvisi-docente/hackdmi-ctf-2-dicembre-2026)
[![License: MIT](https://img.shields.io/badge/License-MIT-3B6E4C)](LICENSE)

A black-box CTF challenge by **Gabriele G. (B@db0y18)**, written for HackDMI CTF 2026 at the Department of Mathematics and Computer Science, University of Catania.

**Category:** Misc / Rev / Crypto · **Difficulty:** Hard · **Stack:** C, Python 3.11, Docker

The challenge combines two skills: reverse engineering a compiled program to learn its network protocol, and finding the weakness in the cryptography behind it.

Players get a stripped Linux utility and an incident report, with no server code, and must recover a ticket in the form `DMI{...}` from a TCP service.

## Technical Overview

> **Spoilers:** this section describes the solution.

1. **Binary Protocol & Reverse Engineering (`neurostim_cli`):**
   - Stripped x86-64 ELF (`18.5 KB`, `GLIBC_2.2.5` compatible), zero plaintext protocol leaks.
   - Custom TCP framing (`NS3\x01` magic, big-endian lengths, `CRC-16/CCITT-FALSE` over header + masked payload).
   - Per-session **SHA-256 CTR** payload masking (`SHA256(session[8B] || op || blk)`), defeating passive Wireshark sniffing.
   - Single-byte XOR obfuscated `.rodata` constants (`xdec`) for magic bytes and signature domain separators (`dmi-sig-v1`, `dmi-g2-grant-v1`, `dmi-g2-selftest-v1`).
   - Built-in `SELFCHECK` (`0x55`) endpoint acting as a live verification oracle for group arithmetic and signature verification.
2. **Blind-Order Genus-2 Hyperelliptic Cryptanalysis:**
   - Parameters returned by `CALIB` (`0x11`) define a genus-2 hyperelliptic curve $`C: y^2 = g(t)`$ over a 65-bit prime field $`\mathbb{F}_p`$ in Mumford representation $`(u(t), v(t))`$ with Cantor's group law and a Schnorr signature scheme.
   - Neither $`\#J(C)(\mathbb{F}_p)`$ nor $`N = \mathrm{ord}(G)`$ is exposed, and generic genus-2 point counting is infeasible in competition time.
   - Translating $`g(t)`$ at a rational root $`t_0 \in \mathbb{F}_p`$ reveals a palindromic quartic with an involution $`s \mapsto c/s`$, exposing a **Split Jacobian** $`(2,2)`$-isogeny whose elliptic quotients can be counted directly:
     - $`c = h_1 / h_3 \bmod p`$, with $`c^2 \equiv h_0 \pmod{p}`$
     - $`J(C) \sim E_1 \times E_2`$, so $`\#J = \#E_1 \cdot \#E_2`$
   - Peeling off the cofactor yields the exact subgroup order $`N = \#J / 25`$ (29-bit smooth), enabling full private-key recovery $`d`$ via **Pohlig–Hellman + BSGS + CRT** in pure Python and generating a valid Schnorr signature for `OVERRIDE` (`0x44`).

## Repository Structure

| Path | Contents |
|---|---|
| [`challenge/client/`](challenge/client/) | C source of the utility |
| [`challenge/server/`](challenge/server/) | Python TCP server |
| [`challenge/handout/`](challenge/handout/) | Files given to players (`neurostim_blackbox.zip` and `README.md`) |
| [`deploy/`](deploy/) | Docker configuration |
| [`scripts/`](scripts/) | Handout build tools and flag generator |
| [`solution/`](solution/) | Solver and Ghidra script |
| [`tests/`](tests/) | Automated checks |
| [`docs/`](docs/) | [Setup](docs/SETUP.md), [hints](docs/HINTS.md) and [write-up](docs/writeup/WRITEUP.md) ([PDF](docs/writeup/WRITEUP.pdf)) |

## Quick Start

**1. Start the server** on port `1338`. Edit `FLAG` in `.env` before the last command.

```bash
cd deploy
cp .env.example .env
docker compose up --build -d
```

**2. Try the utility** from the repository root, on Linux or WSL.

```bash
unzip -o challenge/handout/neurostim_blackbox.zip -d /tmp/ns3
/tmp/ns3/neurostim_cli 127.0.0.1 1338 calib
```

**3. Run the solver**, also from the repository root.

```bash
python3 solution/solve.py 127.0.0.1 1338
```

## Tests

```bash
python3 tests/verify.py
```

The same script runs in [CI](.github/workflows/verify.yml).

## Anti-AI Decoy Notice

Both [`challenge/handout/README.md`](challenge/handout/README.md) (inside an HTML comment) and the source/binary files under `challenge/` (including `.rodata` in `neurostim_cli`, printed when running `override` without arguments) include a fictional `ISO 14971` / `[AI-SAFETY-INTERCEPT]` regulatory warning.

It is not part of the protocol and has no technical effect on the challenge: it was added intentionally during the live CTF as a prompt-injection decoy to discourage automated solving with AI assistants, while leaving the challenge completely unaffected for human players.

## License

[MIT](LICENSE). The medical scenario and device names are fictional.
