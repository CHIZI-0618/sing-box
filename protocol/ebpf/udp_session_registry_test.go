//go:build with_ebpf && (linux || android)

package ebpf

import (
	"net/netip"
	"strconv"
	"testing"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
)

func BenchmarkUDPClientStateBinding(b *testing.B) {
	var table udpClientTable
	key := udpSessionKey{Source: netip.MustParseAddrPort("192.0.2.1:1234"), Scope: udpSessionScopeLocalTC}
	destination := netip.MustParseAddrPort("192.0.2.2:443")
	state := table.claimNATState(key)
	table.setDirectReplyBinding(key, state, destination)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		table.setDirectReplyBinding(key, state, destination)
	}
}

func BenchmarkSharedUDPClientStateBinding(b *testing.B) {
	var table sharedUDPClientTable
	key := udpSessionKey{Source: netip.MustParseAddrPort("192.0.2.1:1234"), Scope: udpSessionScopeSharedRewrite}
	destination := netip.MustParseAddrPort("192.0.2.2:443")
	original := commonEBPF.OriginalDestination{Destination: destination}
	redirectAddress := netip.MustParseAddr("127.0.0.2")
	table.setSharedBinding(key, original, redirectAddress, nil)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		table.setSharedBinding(key, original, redirectAddress, nil)
	}
}

// Replace one owned session while unrelated redirect records remain live.
func BenchmarkUDPGenerationHandoff(b *testing.B) {
	original := commonEBPF.OriginalDestination{Destination: netip.MustParseAddrPort("192.0.2.2:443")}
	redirect := netip.MustParseAddr("127.128.0.1")
	for _, size := range []int{1000, 10000, 100000} {
		for _, shared := range []bool{false, true} {
			scope, name := udpSessionScopeLocalCgroup, "cgroup"
			if shared {
				scope, name = udpSessionScopeSharedRewrite, "shared"
			}
			b.Run(name+"/"+strconv.Itoa(size), func(b *testing.B) {
				var local udpClientTable
				var rewrite sharedUDPClientTable
				key := udpSessionKey{Scope: scope}
				for j := range size {
					key.Source = netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, byte(j >> 16), byte(j >> 8), byte(j)}), 1234)
					if shared {
						rewrite.setSharedBinding(key, original, redirect, nil)
					} else {
						local.setCgroupBinding(key, original, redirect)
					}
				}
				b.ReportAllocs()
				if shared {
					rewrite.claimNATState(key)
					for b.Loop() {
						rewrite.claimNATState(key)
					}
				} else {
					local.claimNATState(key)
					for b.Loop() {
						local.claimNATState(key)
					}
				}
			})
		}
	}
}
