# Rebuild the stripped Linux x86-64 client with Docker and repack the handout.
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Write-Host "[*] Building neurostim_cli via Docker..."
docker run --rm -v "${Root}\challenge:/work" -w /work gcc:10-bullseye `
  bash -c "gcc -O2 -Wall -Wextra -Werror -s -o handout/neurostim_cli client/neurostim_cli.c && chmod +x handout/neurostim_cli"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "[*] Packing neurostim_blackbox.zip..."
python (Join-Path $PSScriptRoot "pack_handout.py")
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
