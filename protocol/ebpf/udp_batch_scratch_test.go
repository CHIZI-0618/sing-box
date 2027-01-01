//go:build with_ebpf && (linux || android)

package ebpf

import (
	"net/netip"
	"testing"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

func BenchmarkUDPPacketGroupScratch(b *testing.B) {
	destinations := make([]netip.AddrPort, 64)
	for index := range destinations {
		destinations[index] = netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(10000+index%8))
	}
	client := M.SocksaddrFromNetIP(netip.MustParseAddrPort("198.51.100.1:20000"))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		scratch := acquireUDPPacketGroups()
		for _, destination := range destinations {
			group := scratch.group(destination)
			group.buffers = append(group.buffers, (*buf.Buffer)(nil))
			group.destinations = append(group.destinations, client)
		}
		releaseUDPPacketGroups(scratch)
	}
}

func BenchmarkUDPListenerBatchScratch(b *testing.B) {
	client := M.SocksaddrFromNetIP(netip.MustParseAddrPort("198.51.100.1:20000"))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		scratch := acquireUDPListenerBatch()
		for index := range 64 {
			source := netip.IPv4Unspecified()
			if index&1 != 0 {
				source = netip.IPv6Unspecified()
			}
			scratch.add(nil, nil, client, source)

		}
		releaseUDPListenerBatch(scratch)
	}
}

func TestUDPPacketGroupsKeepFirstSourceUnindexed(t *testing.T) {
	scratch := acquireUDPPacketGroups()
	defer releaseUDPPacketGroups(scratch)
	sources := []netip.AddrPort{
		netip.MustParseAddrPort("192.0.2.1:443"),
		netip.MustParseAddrPort("[2001:db8::1]:443"),
		netip.MustParseAddrPort("192.0.2.1:53"),
	}
	for _, index := range []int{0, 0, 1, 0, 2, 2, 1, 0} {
		group := scratch.group(sources[index])
		if group != &scratch.groups[index] || group.source != sources[index] {
			t.Fatalf("source %d grouped out of order", index)
		}
		if len(scratch.indices) != len(scratch.groups)-1 {
			t.Fatal("expected only additional sources in the index")
		}
	}
}
