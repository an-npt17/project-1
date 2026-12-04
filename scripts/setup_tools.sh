#!/usr/bin/env bash
# Fetch the judges that nixpkgs does not ship (Opengrep, its rules, ESBMC)
# at pinned versions and verify them. Bandit, gosec, Flawfinder and Cppcheck
# come from the Nix dev shell.
# Usage: scripts/setup_tools.sh   (run from the repo root)
set -euo pipefail

DEST=third_party/tools
OPENGREP_VER=v2.1.0
OPENGREP_SHA=d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974
RULES_COMMIT=f1d2b562b414783763fd02a6ed2736eaed622efa
RULES_SHA=9a5f1cd5c625418cc1c776120123e2d4371df9bb66e099426b17c3488e13619d
ESBMC_VER=v8.8
ESBMC_SHA=6ca6ea531ce680924145fd3058fc3a22a8485153dea0ccd7e4a213cf59da230a

fetch() { [[ -f "$2" ]] || curl -fL --retry 5 --retry-all-errors -o "$2" "$1"; echo "$3  $2" | sha256sum -c -; }

mkdir -p "$DEST"
fetch "https://github.com/opengrep/opengrep/releases/download/${OPENGREP_VER}/opengrep_linux_x86" \
  "$DEST/opengrep" "$OPENGREP_SHA"
chmod +x "$DEST/opengrep"

fetch "https://codeload.github.com/opengrep/opengrep-rules/tar.gz/${RULES_COMMIT}" \
  "$DEST/opengrep-rules.tar.gz" "$RULES_SHA"
rm -rf "$DEST/opengrep-rules" && mkdir -p "$DEST/opengrep-rules"
tar -xzf "$DEST/opengrep-rules.tar.gz" -C "$DEST/opengrep-rules" --strip-components=1

fetch "https://github.com/esbmc/esbmc/releases/download/${ESBMC_VER}/esbmc-linux.zip" \
  "$DEST/esbmc-linux.zip" "$ESBMC_SHA"
rm -rf "$DEST/esbmc" && unzip -q "$DEST/esbmc-linux.zip" -d "$DEST/esbmc"
chmod +x "$DEST"/esbmc/release/bin/*

# The release binaries are dynamically linked; on NixOS they need nix-ld.
"$DEST/opengrep" --version
"$DEST/esbmc/release/bin/esbmc" --version
echo "done: $DEST"
