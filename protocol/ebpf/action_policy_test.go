//go:build with_ebpf && (linux || android)

package ebpf

import (
	"net/netip"
	"reflect"
	"testing"

	"go4.org/netipx"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
)

func TestCompileActionPolicyKeepsDestinationSemanticsInSync(t *testing.T) {
	var local, shared commonEBPF.ActionScope
	fakeIPv4 := netip.MustParsePrefix("198.18.0.0/15")
	fakeIPv6 := netip.MustParsePrefix("fd00:eb0f::/48")
	ports := []portRange{{Start: 443, End: 443}}
	appendDestinationPolicy(&local, true, ports, dnsModeRespectPolicy, fakeIPv4, fakeIPv6, nil, true, true)
	appendDestinationPolicy(&shared, true, ports, dnsModeRespectPolicy, fakeIPv4, fakeIPv6, nil, true, true)
	if !reflect.DeepEqual(local.DestinationCIDR, shared.DestinationCIDR) {
		t.Fatalf("local/shared destination CIDR semantics diverged:\nlocal=%+v\nshared=%+v", local.DestinationCIDR, shared.DestinationCIDR)
	}
	if !reflect.DeepEqual(local.DestinationPort, shared.DestinationPort) {
		t.Fatalf("local/shared destination port semantics diverged:\nlocal=%+v\nshared=%+v", local.DestinationPort, shared.DestinationPort)
	}
}

func TestSharedSourceDefaultPreservesIncludePolicy(t *testing.T) {
	for _, test := range []struct {
		cidrs, macs int
		want        commonEBPF.Decision
	}{
		{0, 0, commonEBPF.DecisionIntercept},
		{1, 0, commonEBPF.DecisionPass},
		{0, 1, commonEBPF.DecisionPass},
		{1, 1, commonEBPF.DecisionPass},
	} {
		if got := sharedSourceDefault(test.cidrs, test.macs); got != test.want {
			t.Fatalf("CIDRs=%d MACs=%d: default=%v, want %v", test.cidrs, test.macs, got, test.want)
		}
	}
}

func TestPrivateBypassOptionsRemainIndependent(t *testing.T) {
	for _, local := range []bool{false, true} {
		for _, shared := range []bool{false, true} {
			inbound := &Inbound{
				localPolicy:         localUIDPolicy{BypassPrivateAddress: local},
				sharedBypassPrivate: shared,
				enableTCP:           true,
				enableUDP:           true,
			}
			if _, err := inbound.compileActionPolicy(); err != nil {
				t.Fatal(err)
			}
			for _, scope := range []struct {
				enabled   bool
				decisions []commonEBPF.CIDRDecision
			}{{local, inbound.localInitialDestinations}, {shared, inbound.sharedInitialDestinations}} {
				if !scope.enabled {
					if len(scope.decisions) != 0 {
						t.Fatalf("disabled private bypass emitted rules: %+v", scope.decisions)
					}
					continue
				}
				if len(scope.decisions) != len(eBPFPrivateDestinationPrefixes) {
					t.Fatal("private bypass lost address ranges")
				}
				for index, prefix := range eBPFPrivateDestinationPrefixes {
					if scope.decisions[index] != (commonEBPF.CIDRDecision{Prefix: prefix, Action: commonEBPF.DecisionPass}) {
						t.Fatalf("private range %v lost its pass action", prefix)
					}
				}
			}
		}
	}
}

func TestCompileProcessUIDPolicySubtractsExcludedRanges(t *testing.T) {
	inbound := &Inbound{
		localPolicy: localUIDPolicy{
			IncludeUIDConfigured: true,
			IncludeUID:           []uidRange{{Start: 1000, End: 1999}},
			ExcludeUID:           []uidRange{{Start: 1400, End: 1499}},
		},
	}
	decisions, defaultAction := inbound.compileProcessUIDPolicy()
	if defaultAction != commonEBPF.DecisionPass {
		t.Fatalf("default action = %v, want pass", defaultAction)
	}
	want := []commonEBPF.UIDDecision{
		{Start: 1000, End: 1399, Action: commonEBPF.DecisionIntercept},
		{Start: 1500, End: 1999, Action: commonEBPF.DecisionIntercept},
	}
	if len(decisions) != len(want) {
		t.Fatalf("decisions = %+v, want %+v", decisions, want)
	}
	for index := range want {
		if decisions[index] != want[index] {
			t.Fatalf("decisions = %+v, want %+v", decisions, want)
		}
	}
}

func TestCompileProcessUIDPolicyUsesExcludeActionsByDefault(t *testing.T) {
	inbound := &Inbound{localPolicy: localUIDPolicy{
		ExcludeUID: []uidRange{{Start: 10000, End: 10010}},
	}}
	decisions, defaultAction := inbound.compileProcessUIDPolicy()
	if defaultAction != commonEBPF.DecisionIntercept {
		t.Fatalf("default action = %v, want intercept", defaultAction)
	}
	if len(decisions) != 1 || decisions[0].Action != commonEBPF.DecisionPass {
		t.Fatalf("decisions = %+v, want one pass decision", decisions)
	}
}

func TestCombineDestinationDecisionsRetainsStaticPasses(t *testing.T) {
	var builder netipx.IPSetBuilder
	builder.AddPrefix(netip.MustParsePrefix("203.0.113.1/25"))
	builder.AddPrefix(netip.MustParsePrefix("203.0.113.128/25"))
	set, err := builder.IPSet()
	if err != nil {
		t.Fatal(err)
	}
	combined, err := destinationSnapshot([]*netipx.IPSet{set}, []commonEBPF.CIDRDecision{
		{Prefix: netip.MustParsePrefix("192.168.0.0/16"), Action: commonEBPF.DecisionPass},
		{Prefix: netip.MustParsePrefix("203.0.113.0/26"), Action: commonEBPF.DecisionPass},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(combined) != 2 || combined[1].Prefix != netip.MustParsePrefix("203.0.113.0/24") {
		t.Fatalf("combined decisions = %+v, want static and dynamic pass entries", combined)
	}
}

func TestAppendDestinationPolicyForcesBypassExclude(t *testing.T) {
	var scope commonEBPF.ActionScope
	appendDestinationPolicy(&scope, true, nil, dnsModeRespectPolicy,
		netip.Prefix{}, netip.Prefix{},
		[]netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")},
		true, true)
	var forced bool
	for _, decision := range scope.DestinationCIDR {
		if decision.Prefix == netip.MustParsePrefix("100.64.0.0/10") && decision.Action == commonEBPF.DecisionIntercept {
			forced = true
		}
	}
	if !forced {
		t.Fatalf("bypass_exclude prefix was not emitted as force-intercept: %+v", scope.DestinationCIDR)
	}
}

func TestNormalizeBypassExclude(t *testing.T) {
	v4 := netip.MustParsePrefix("100.64.0.0/10")
	v6 := netip.MustParsePrefix("fd7a:115c:a1e0::/48")
	if got, err := normalizeCIDRs("local.bypass_exclude", []netip.Prefix{v4, v6}); err != nil || len(got) != 2 {
		t.Fatalf("valid v4+v6 rejected: %v, %v", got, err)
	}
	if _, err := normalizeCIDRs("local.bypass_exclude", []netip.Prefix{v4, netip.MustParsePrefix("10.0.0.0/8")}); err != nil {
		t.Fatal(err)
	}
	if _, err := normalizeCIDRs("local.bypass_exclude", []netip.Prefix{v6, netip.MustParsePrefix("fd00::/8")}); err != nil {
		t.Fatal(err)
	}
	// IPv4-mapped IPv6 is converted to its IPv4 form, not rejected outright.
	mapped, err := normalizeCIDRs("local.bypass_exclude", []netip.Prefix{netip.MustParsePrefix("::ffff:100.64.0.0/104")})
	if err != nil || len(mapped) != 1 || mapped[0].String() != "100.0.0.0/8" {
		t.Fatalf("IPv4-mapped IPv6 not converted to IPv4: %v, %v", mapped, err)
	}
	if got, err := normalizeCIDRs("local.bypass_exclude", nil); err != nil || got != nil {
		t.Fatalf("empty input: got %v, %v", got, err)
	}
}

func TestIndependentForcePrefixesWithFakeIP(t *testing.T) {
	i := &Inbound{
		enableTCP: true, enableUDP: true,
		localDNSMode: dnsModeRespectPolicy, sharedDNSMode: dnsModeRespectPolicy,
		localBypassExclude:  []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("10.0.0.0/8")},
		sharedBypassExclude: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")},
		fakeIPIPv4Prefix:    netip.MustParsePrefix("198.18.0.0/15"),
		fakeIPIPv6Prefix:    netip.MustParsePrefix("fd00::/48"),
	}
	if _, err := i.compileActionPolicy(); err != nil {
		t.Fatal(err)
	}
}

func TestPortActionsExplicitlyEncodeDNSStage(t *testing.T) {
	for _, mode := range []string{dnsModeHijack, dnsModeRespectPolicy, dnsModeOff} {
		var scope commonEBPF.ActionScope
		appendPortDecisions(&scope, []portRange{{Start: 53, End: 53}}, mode, true, true)
		if len(scope.DestinationPort) != 2 {
			t.Fatal("missing TCP/UDP actions")
		}
		for _, rule := range scope.DestinationPort {
			if rule.Port != 53 || rule.AfterSelectors != (mode == dnsModeRespectPolicy) {
				t.Fatalf("wrong DNS stage: %+v", rule)
			}
			if (rule.Action == commonEBPF.DecisionPass) != (mode == dnsModeOff) {
				t.Fatalf("wrong DNS action: %+v", rule)
			}
		}
	}
}

func TestUIDRangeBoundaries(t *testing.T) {
	// The application accepts the full uint32 domain, including its last UID.
	all := uidRange{Start: 0, End: ^uint32(0)}
	if got := normalizeUIDRanges([]uidRange{all, {Start: 50, End: 51}}); len(got) != 1 || got[0] != all {
		t.Fatalf("overlap at maximum UID: %v", got)
	}
	original := uidRange{Start: 100, End: 200}
	if got := subtractUIDRanges([]uidRange{original}, []uidRange{{Start: 1, End: 10}}); len(got) != 1 || got[0] != original {
		t.Fatalf("unrelated exclusion expanded range: %v", got)
	}
}

func BenchmarkCombineDestination(b *testing.B) {
	var ips netipx.IPSetBuilder
	for n := 0; n < 1024; n++ {
		ips.AddPrefix(netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(n >> 8), byte(n), 0}), 25))
	}
	set, err := ips.IPSet()
	if err != nil {
		b.Fatal(err)
	}
	static := []commonEBPF.CIDRDecision{{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Action: commonEBPF.DecisionPass}}
	for b.Loop() {
		policy, err := destinationSnapshot([]*netipx.IPSet{set}, static, nil)
		if err != nil || len(policy) != 1025 {
			b.Fatal(len(policy), err)
		}
	}
}

func TestRejectInvalidStaticDestinationPasses(t *testing.T) {
	for _, decision := range []commonEBPF.CIDRDecision{
		{Action: commonEBPF.DecisionPass},
		{Action: commonEBPF.DecisionIntercept, Prefix: netip.MustParsePrefix("2001:db8::/32")},
	} {
		if _, err := destinationSnapshot(nil, []commonEBPF.CIDRDecision{decision}, nil); err == nil {
			t.Fatalf("accepted %+v", decision)
		}
	}
}

func TestDestinationSnapshotMatchesIPSet(t *testing.T) {
	// Exercise every split across inputs, including nested and adjacent
	// ranges, a family transition and the last address of each family.
	ranges := []string{
		"192.0.2.3-192.0.2.9", "192.0.2.5-192.0.2.7", "192.0.2.10-192.0.2.15",
		"192.0.2.14-192.0.2.26", "255.255.255.255-255.255.255.255",
		"::-::1", "2001:db8::1-2001:db8::33", "2001:db8::34-2001:db8::ff",
		"ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
	}
	for mask := 0; mask < 1<<len(ranges); mask++ {
		var builders [2]netipx.IPSetBuilder
		var reference netipx.IPSetBuilder
		for n, raw := range ranges {
			r := netipx.MustParseIPRange(raw)
			builders[mask>>n&1].AddRange(r)
			reference.AddRange(r)
		}
		sets := make([]*netipx.IPSet, 2)
		for n := range builders {
			set, err := builders[n].IPSet()
			if err != nil {
				t.Fatal(err)
			}
			sets[n] = set
		}
		expected, err := reference.IPSet()
		if err != nil {
			t.Fatal(err)
		}
		got, err := destinationSnapshot(sets, nil, nil)
		want := expected.Prefixes()
		if err != nil || len(got) != len(want) {
			t.Fatal(mask, got, err)
		}
		for n, p := range want {
			if got[n].Prefix != p || got[n].Action != commonEBPF.DecisionPass {
				t.Fatalf("split %d entry %d: %v, want pass %v", mask, n, got[n], p)
			}
		}
	}
}
