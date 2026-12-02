#!/bin/zsh
set -eu
cd -- "${0:A:h}"
if (( $# == 0 )); then
  print 'Полностью закрой World of Warcraft перед установкой.'
  read '?После закрытия игры нажми Enter: '
  /usr/bin/arch -arm64 /usr/bin/python3 ./prepare_client.py --prepare
  exec /usr/bin/arch -arm64 /usr/bin/python3 ./prepare_client.py --install --confirmed-closed
fi
exec /usr/bin/arch -arm64 /usr/bin/python3 ./prepare_client.py --install "$@"
