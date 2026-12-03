#!/bin/sh
set -eu
repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
test_dir=$(mktemp -d "$repo_dir/.test-work.XXXXXX")
trap 'rm -rf "$test_dir"' EXIT HUP INT TERM
python3 -B "$repo_dir/tests/controller_test.py"
/usr/bin/clang -std=c11 -Wall -Wextra -Werror -pthread -I"$repo_dir/src" \
    "$repo_dir/tests/writer_test.c" "$repo_dir/src/pkt_writer.c" -o "$test_dir/writer_test"
"$test_dir/writer_test" "$test_dir/capture.pkt"
python3 - "$repo_dir" "$test_dir/capture.pkt" <<'PY'
from pathlib import Path
import sys
sys.path.insert(0, sys.argv[1])
from inspect_pkt import inspect_capture
capture = Path(sys.argv[2])
summary = inspect_capture(capture, 0)
assert summary['packets'] == 400, summary
assert summary['build_matches'], summary
assert sorted(summary['directions'].values()) == [200, 200], summary
assert summary['payload_bytes'] == 1600, summary
assert capture.stat().st_mode & 0o077 == 0
print('PKT inspector: 400 packets, both directions, build 71263, owner-only file passed')
PY
