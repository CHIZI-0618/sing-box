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

func TestUDPGenerationRedirectOwnership(t *testing.T) {
	client := netip.MustParseAddrPort("192.0.2.1:1234")
	first, reused := netip.MustParseAddr("127.128.0.1"), netip.MustParseAddr("127.128.0.2")
	original := commonEBPF.OriginalDestination{Destination: netip.MustParseAddrPort("192.0.2.2:443")}
	other := commonEBPF.OriginalDestination{Destination: netip.MustParseAddrPort("192.0.2.3:53")}
	var local udpClientTable
	a := udpSessionKey{Source: client, Scope: udpSessionScopeLocalCgroup, SocketCookie: 1}
	b := a
	b.SocketCookie++
	local.setCgroupBinding(a, original, first)
	local.setCgroupBinding(a, other, reused)
	previous := local.claimNATState(a)
	local.setCgroupBinding(b, other, reused)
	current := local.claimNATState(a)
	local.deleteWithCleanup(a, previous)
	if k, _, ok := local.cachedCgroupOriginal(client, first); !ok || k != a {
		t.Fatal("lost cgroup redirect on handoff")
	}
	if k, _, ok := local.cachedCgroupOriginal(client, reused); !ok || k != b {
		t.Fatal("stole cgroup redirect from another socket")
	}
	if cleanup := local.deleteWithCleanup(a, current); len(cleanup.cgroupRedirects) != 1 || cleanup.cgroupRedirects[0] != first {
		t.Fatalf("wrong cgroup release: %+v", cleanup)
	}
	if k, _, ok := local.cachedCgroupOriginal(client, reused); !ok || k != b {
		t.Fatal("removed another socket's redirect")
	}

	var shared sharedUDPClientTable
	a = udpSessionKey{Source: client, Scope: udpSessionScopeSharedRewrite, InterfaceIndex: 1}
	b = a
	b.InterfaceIndex++
	shared.setSharedBinding(a, original, first, nil)
	shared.setSharedBinding(a, other, reused, nil)
	old := shared.claimNATState(a)
	shared.setSharedBinding(b, other, reused, nil)
	next := shared.claimNATState(a)
	if released := shared.deleteClient(a, old); len(released) != 0 {
		t.Fatal("stale generation released flows")
	}
	if k, _, ready, ok := shared.cachedPacketState(client, first); !ok || !ready || k != a {
		t.Fatal("lost shared redirect on handoff")
	}
	if k, _, _, ok := shared.cachedPacketState(client, reused); !ok || k != b {
		t.Fatal("stole shared redirect from another interface")
	}
	if released := shared.deleteClient(a, next); len(released) != 1 || released[0].reference.address != first {
		t.Fatalf("wrong flow release: %+v", released)
	}
	if k, _, _, ok := shared.cachedPacketState(client, reused); !ok || k != b {
		t.Fatal("removed another interface's redirect")
	}
}

func TestCgroupBindDuringGenerationHandoff(t *testing.T) {
	var table udpClientTable
	key := udpSessionKey{Source: netip.MustParseAddrPort("192.0.2.1:1234"), Scope: udpSessionScopeLocalCgroup}
	original := commonEBPF.OriginalDestination{Destination: netip.MustParseAddrPort("192.0.2.2:443")}
	redirect := netip.MustParseAddr("127.128.0.1")
	state := table.claimNATState(key)
	for range 128 {
		done := make(chan struct{})
		go func() {
			table.setCgroupBinding(key, original, redirect)
			close(done)
		}()
		next := table.claimNATState(key)
		table.deleteWithCleanup(key, state)
		<-done
		if _, got, ok := table.cachedCgroupOriginal(key.Source, redirect); !ok || got.Destination != original.Destination {
			t.Fatal("binding was published to a stale generation")
		}
		state = next
	}
}
