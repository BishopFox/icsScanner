#!/usr/bin/env bash
# Build the PROFINET DCP Spicy analyzer into a loadable Zeek object (.hlto).
# Requires spicyz (zeek-spicy) on PATH. The .hlto is platform-specific — build it where you deploy.
set -euo pipefail
cd "$(dirname "$0")"
spicyz -o profinet_dcp.hlto profinet_dcp.spicy profinet_dcp.evt
echo "built profinet_dcp.hlto"
