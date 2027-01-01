#!/usr/bin/env bash
set -euo pipefail

# Development API changes land with an exact consumer pin. Neither module
# may silently select another revision through a workspace or a replace.
export GOWORK=off
module=github.com/CHIZI-0618/sing-ebpf
pin=$(awk -v m="$module" '$1 == m {print $2}' go.mod)
test -n "$pin"
for dir in . test; do
  (
    cd "$dir"
    declared=$(awk -v m="$module" '$1 == m {print $2}' go.mod)
    selected=$(go list -mod=readonly -m -f '{{if .Replace}}replace {{end}}{{.Version}}' "$module")
    echo "$dir: declared $declared, selected $selected"
    [[ "$declared" == "$pin" && "$selected" == "$pin" ]]
  )
done

# Ordinary builds must stay independent of the kernel module.
unconditional=$(go list -mod=readonly -deps ./cmd/sing-box)
if grep -Fq "$module" <<<"$unconditional"; then
  echo "sing-ebpf imported without with_ebpf" >&2
  exit 1
fi

# Update the comparison point when synchronizing the upstream testing branch.
# Report changes to upstream files separately from new files and generated code.
base=6ce13cc0689d78a035b90d350103a7a5ac3f592c
if ! git cat-file -e "$base^{commit}" 2>/dev/null; then
  git fetch --depth=1 --no-tags origin "$base"
fi
git diff --diff-filter=M --numstat "$base" HEAD -- '*.go' ':!**/*_test.go' ':!*_test.go' ':!*.pb.go' |
  awk '{print; added+=$1; removed+=$2} END {printf "Modified upstream Go files: %d (+%d/-%d)\n", NR, added, removed}'
