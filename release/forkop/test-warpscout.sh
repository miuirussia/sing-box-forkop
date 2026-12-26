#!/usr/bin/env bash
set -euo pipefail
PROJECT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
cd "$PROJECT/common/warpscout/engine"
"${CC:-cc}" -std=c11 -D_GNU_SOURCE -O2 -Wall -Wextra -Wno-unused-parameter \
  -o "$WORK/warpscout-test" tests/test_main.c src/wgcrypto.c src/wg.c \
  src/netpkt.c src/json.c vendor/monocypher.c
"$WORK/warpscout-test"
"${CC:-cc}" -std=c11 -D_GNU_SOURCE -O2 -Wall -Wextra -Wno-unused-parameter \
  -o "$WORK/warpscout" src/main.c src/wgcrypto.c src/wg.c \
  src/netpkt.c src/json.c vendor/monocypher.c
cd "$PROJECT"
WARPSCOUT_TEST_ENGINE="$WORK/warpscout" go test -race -tags integration ./common/warpscout
