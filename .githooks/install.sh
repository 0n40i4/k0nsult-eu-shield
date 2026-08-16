#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# .githooks/install.sh — jednorazowa aktywacja lokalnych git hookow tego repo.
#
# git NIE uzywa .githooks/ automatycznie — trzeba wskazac core.hooksPath.
# Bez package.json/husky w tym repo (patrz sbom.json: node_libraries=0),
# wiec plain `git config` zamiast npm postinstall.

set -e

ROOT="$(git rev-parse --show-toplevel)"
git config core.hooksPath "$ROOT/.githooks"
chmod +x "$ROOT/.githooks/pre-commit" 2>/dev/null || true

echo "OK: core.hooksPath -> $ROOT/.githooks"
echo "Pre-commit bedzie teraz auto-regenerowac sbom.json (patrz CONTRIBUTING.md)."
echo "Wymaga sasiedniego klonu: git clone https://github.com/0n40i4/k0nsult-tools ../k0nsult-tools"
