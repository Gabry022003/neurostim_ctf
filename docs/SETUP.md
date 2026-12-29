# Setup & Deployment — NeuroStim-III (`NS3-FW24`)

Deployment and verification guide for running the challenge locally or on CTF infrastructure.

## Architecture
- **Zero Python source code is shipped to players** (`server.py`, `jacobian.py`, and `curve_params.py` stay strictly server-side).
- The gateway speaks a **custom masked binary telemetry protocol** (magic header `NS3\x01`, opcodes, per-session SHA-256 CTR payload masking, CRC-16/CCITT-FALSE).
- The player handout (`challenge/handout/neurostim_blackbox.zip`) contains only the **stripped Linux x86_64 ELF binary** `neurostim_cli` (`GLIBC_2.2.5`) and `challenge/handout/README.md`.

## Deploy with Docker

```bash
cd deploy
cp .env.example .env
# Edit deploy/.env -> set FLAG and an optional fixed ATTEST_SECRET
docker compose up --build -d          # listens on :1338
```

- Runtime has **zero third-party dependencies** (Python 3.11 stdlib only).
- `GROUP_ORDER` is set server-side inside `deploy/Dockerfile`.
- Setting `ATTEST_SECRET` in `.env` keeps the signing key `d` / `Q` constant across container restarts; leaving it empty generates a fresh random secret on every startup.
- Built-in concurrency & DoS protection (all configurable in `.env`):
  - `MAX_CONNS=128` global concurrent connections (`pids_limit: 512`)
  - `MAX_PER_IP=6` concurrent connections per IP (raise or set `MAX_PER_IP=0` behind a shared NAT/proxy)
  - `CONN_TIMEOUT=30` s per-read idle timeout
  - `SESSION_TTL=90` s hard wall-clock lifetime per connection (prevents slow-read / trickle hold-open)
  - `MAX_OPS=64` max frames per connection
  - `MAX_OVERRIDE=3` override attempts per connection (`0.5 s` backoff on `E05`, then `E07` + close)

## Rebuilding the Handout Binary

To rebuild the stripped Linux x86-64 ELF binary and repack `challenge/handout/neurostim_blackbox.zip` via Docker (`gcc:10-bullseye`):

- Windows PowerShell: `.\scripts\build_handout.ps1`
- Linux / macOS: `./scripts/build_handout.sh`

## Verify Locally

```bash
python3 tests/verify.py     # audits zip/ELF, limits, TTL, and runs solve.py
```
