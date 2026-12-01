#!/usr/bin/env bash
set -euo pipefail

sudo apt-get update
sudo apt-get install -y libasound2t64
compiler="$RUNNER_TEMP/vectrune-compiler"
mkdir -p "$compiler"
cd "$compiler"
curl --fail --silent --show-error --location --retry 3 \
  https://github.com/davethomas11/vectrune/releases/download/v0.3.14/vectrune-linux-x86_64.tar.gz \
  --output vectrune.tar.gz
echo '9651762e64c44174570ea1418ea067c25a8d63c3b3ad6131c4053fb46b2c0027  vectrune.tar.gz' | sha256sum --check
tar -xzf vectrune.tar.gz vectrune
echo "$compiler" >> "$GITHUB_PATH"
