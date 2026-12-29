#!/usr/bin/env bash
# Rebuild the stripped Linux x86-64 client with Docker and repack the handout.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
echo "[*] Building neurostim_cli via Docker..."
docker run --rm -v "$ROOT/challenge:/work" -w /work gcc:10-bullseye \
  bash -c "gcc -O2 -Wall -Wextra -Werror -s -o handout/neurostim_cli client/neurostim_cli.c && chmod +x handout/neurostim_cli"
echo "[*] Packing neurostim_blackbox.zip..."
python3 "$ROOT/scripts/pack_handout.py"
