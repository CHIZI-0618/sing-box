//go:build with_ebpf && (linux || android)

package route

import "github.com/sagernet/sing-box/internal/ebpfsocket"

type ebpfSelfBypassState = ebpfsocket.State
