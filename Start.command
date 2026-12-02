#!/bin/zsh
set -eu
cd -- "${0:A:h}"
exec /usr/bin/arch -arm64 /usr/bin/python3 ./sniffer.py "$@"
