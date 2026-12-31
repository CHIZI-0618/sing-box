#!/usr/bin/env bash
# Emit fpm mappings or stage drop-ins in the package root.
set -euo pipefail
tags=${BUILD_TAGS:-}
case ",${tags// /,}," in
  *,with_ebpf,*) ;;
  *) exit 0 ;;
esac

name=50-sing-box-ebpf.conf
for unit in sing-box.service sing-box@.service; do
  dest="/usr/lib/systemd/system/$unit.d/$name"
  if [[ $# == 0 ]]; then
    printf 'release/config/%s=%s\n' "$name" "$dest"
  else
    install -Dm644 "$(dirname "$0")/config/$name" "${1:?package root required}$dest"
  fi
done
