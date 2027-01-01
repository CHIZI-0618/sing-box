//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"net/netip"
	"testing"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type packetTestRouter struct {
	adapter.Router
	set adapter.RuleSet
}

func (r packetTestRouter) RuleSet(tag string) (adapter.RuleSet, bool) {
	return r.set, r.set != nil && tag == r.set.Name()
}

func packetTestRules(t testing.TB, set adapter.RuleSet, configs ...string) []adapter.Rule {
	t.Helper()
	ctx := service.ContextWith[adapter.Router](context.Background(), packetTestRouter{set: set})
	var result []adapter.Rule
	for _, config := range configs {
		var opt option.Rule
		require.NoError(t, json.UnmarshalContext(ctx, []byte(config), &opt))
		r, err := R.NewRule(ctx, nil, opt, true)
		require.NoError(t, err)
		require.NoError(t, r.Start())
		t.Cleanup(func() { require.NoError(t, r.Close()) })
		result = append(result, r)
	}
	return result
}

func TestStaticPacketBypass(t *testing.T) {
	rules := packetTestRules(t, nil,
		`{"inbound":"another","action":"reject"}`,
		`{"inbound":"in","ip_cidr":"203.0.113.0/24","action":"bypass"}`,
		`{"network":"udp","port":[53,443],"port_range":"65534:65535","action":"bypass"}`,
		`{"source_ip_cidr":"192.0.2.0/24","action":"bypass"}`,
		`{"action":"sniff"}`,
		`{"port":123,"action":"bypass"}`)
	p := compilePacketPolicy(rules, "in", true, true)
	require.Equal(t, []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, p.destinations)
	require.Len(t, p.ports, 3)
	for _, port := range p.ports {
		require.EqualValues(t, commonEBPF.ProtocolUDP, port.Protocol)
		require.Equal(t, commonEBPF.DecisionPass, port.Action)
		require.Contains(t, []uint16{443, 65534, 65535}, port.Port)
	}
	var local, shared commonEBPF.ActionScope
	p.apply(&local, false, false)
	p.apply(&shared, true, true)
	require.Empty(t, local.SourceCIDR)
	require.Len(t, shared.SourceCIDR, 1)
	i := Inbound{preMatch: p, dataPlanes: dataPlanePlan{local: dataPlaneCgroup}, fakeIPIPv4Prefix: netip.MustParsePrefix("198.18.0.0/15")}
	require.True(t, i.needsLPMPolicy())
	require.True(t, i.fakeIPForceInterceptRequired(false))
}

func TestStaticPacketBarrier(t *testing.T) {
	for _, first := range []string{
		`{"domain_suffix":"example.cn","action":"route","outbound":"proxy"}`,
		`{"ip_cidr":"192.0.2.0/24","port":443,"action":"bypass"}`,
		`{"port":80,"invert":true,"action":"bypass"}`,
		`{"port":80,"override_port":123,"action":"bypass"}`,
		`{"port":80,"outbound":"direct","action":"bypass"}`,
		`{"port_range":"1:65535","action":"bypass"}`,
		`{"action":"sniff"}`,
		`{"type":"logical","mode":"and","rules":[{"port":80},{"network":"tcp"}],"action":"bypass"}`,
	} {
		rules := packetTestRules(t, nil, first, `{"port":443,"action":"bypass"}`)
		p := compilePacketPolicy(rules, "in", true, true)
		require.Empty(t, p.ports, first)
		require.Empty(t, p.destinations, first)
	}
}

func TestStaticPacketRuleSet(t *testing.T) {
	for _, tc := range []struct {
		rule string
		pure bool
	}{
		{`{"ip_cidr":"203.0.113.0/24"}`, true},
		{`{"ip_cidr":"::/0"}`, true},
		{`{"ip_cidr":"::ffff:0:0/96"}`, false},
		{`{"source_ip_cidr":"192.0.2.0/24"}`, false},
		{`{"ip_cidr":"203.0.113.0/24","invert":true}`, false},
		{`{"ip_cidr":"203.0.113.0/24","port":443}`, false},
		{`{"type":"logical","mode":"and","rules":[{"ip_cidr":"203.0.113.0/24"},{"port":443}]}`, false},
	} {
		var config option.RuleSet
		require.NoError(t, json.UnmarshalContext(context.Background(), []byte(`{"type":"inline","tag":"geo","rules":[`+tc.rule+`]}`), &config))
		set, err := R.NewLocalRuleSet(context.Background(), nil, "geo", config)
		require.NoError(t, err)
		rules := packetTestRules(t, set, `{"rule_set":"geo","action":"bypass"}`)
		p := compilePacketPolicy(rules, "in", true, true)
		require.Len(t, p.sets, 1)
		sets, pure := R.StaticDestinationIPSets(p.sets[0])
		require.Equal(t, tc.pure, pure)
		require.Equal(t, tc.pure, len(sets) == 1)
	}
}

func TestStaticPacketPortOrder(t *testing.T) {
	drop := `{"network":"udp","port":443,"action":"reject","method":"drop"}`
	pass := `{"port":443,"action":"bypass"}`
	for _, tc := range []struct {
		name          string
		first, second string
		wantDrop      bool
	}{
		{"drop first", drop, pass, true}, {"pass first", pass, drop, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := compilePacketPolicy(packetTestRules(t, nil, tc.first, tc.second, `{"ip_cidr":"203.0.113.0/24","action":"bypass"}`), "in", true, true)
			require.Empty(t, p.destinations)
			for _, plane := range []dataPlaneKind{dataPlaneCgroup, dataPlaneSocketAssign, dataPlanePacketRewrite} {
				var scope commonEBPF.ActionScope
				p.apply(&scope, plane == dataPlanePacketRewrite, plane != dataPlaneCgroup)
				var tcp, udp int
				for _, port := range scope.DestinationPort {
					if port.Protocol == commonEBPF.ProtocolTCP {
						tcp++
						require.False(t, port.DropIfSelected)
					} else {
						udp++
						require.Equal(t, tc.wantDrop, port.DropIfSelected)
					}
				}
				require.Equal(t, 1, tcp)
				if plane == dataPlaneCgroup && tc.wantDrop {
					require.Zero(t, udp)
				} else {
					require.Equal(t, 1, udp)
				}
			}
		})
	}
}

func TestStaticPacketDropBoundaries(t *testing.T) {
	for _, cfg := range []string{
		`{"port":443,"action":"reject"}`,
		`{"port":443,"action":"reject","no_drop":true}`,
		`{"port":443,"domain":"example.com","action":"reject","method":"drop"}`,
		`{"port":53,"action":"reject","method":"drop"}`,
	} {
		p := compilePacketPolicy(packetTestRules(t, nil, cfg), "in", true, true)
		require.Empty(t, p.ports, cfg)
	}
	p := compilePacketPolicy(packetTestRules(t, nil, `{"port":443,"action":"reject","method":"drop"}`), "in", true, true)
	scope := commonEBPF.ActionScope{DestinationPort: []commonEBPF.PortDecision{{Protocol: commonEBPF.ProtocolTCP, Port: 443, Action: commonEBPF.DecisionPass}}}
	p.apply(&scope, false, true)
	require.Len(t, scope.DestinationPort, 2)
	require.False(t, scope.DestinationPort[0].DropIfSelected)
	require.True(t, scope.DestinationPort[1].DropIfSelected)
}

func TestStaticPacketCapacityKeepsWholeRules(t *testing.T) {
	p := compilePacketPolicy(packetTestRules(t, nil,
		`{"network":"tcp","port":80,"action":"bypass"}`,
		`{"port_range":"443:444","action":"reject","method":"drop"}`,
		`{"port":8080,"action":"bypass"}`), "in", true, true)
	var scope commonEBPF.ActionScope
	for n := 0; n < commonEBPF.TCPolicyPortCapacity-4; n++ {
		scope.DestinationPort = append(scope.DestinationPort, commonEBPF.PortDecision{Protocol: commonEBPF.ProtocolUDP, Port: uint16(10000 + n), Action: commonEBPF.DecisionPass})
	}
	p.apply(&scope, false, true)
	require.Len(t, scope.DestinationPort, commonEBPF.TCPolicyPortCapacity-3)
	require.EqualValues(t, 80, scope.DestinationPort[len(scope.DestinationPort)-1].Port)
}

func TestStaticPacketRuleSetWithdrawal(t *testing.T) {
	var inbound Inbound
	for _, snapshot := range []struct {
		rule string
		want string
	}{
		{`{"ip_cidr":"192.0.2.0/24"}`, "192.0.2.0/24"},
		{`{"ip_cidr":"192.0.2.0/24","domain":"example.org"}`, ""},
		{`{"ip_cidr":["192.0.2.0/24","::ffff:203.0.113.0/120"]}`, ""},
		{`{"ip_cidr":"2001:db8::/32"}`, "2001:db8::/32"},
		{`{"ip_cidr":"192.0.2.0/25"},{"ip_cidr":"192.0.2.128/25"}`, "192.0.2.0/24"},
		{`{"ip_cidr":"192.0.2.0/25"},{"ip_cidr":"::ffff:203.0.113.0/120"}`, ""},
	} {
		var config option.RuleSet
		require.NoError(t, json.UnmarshalContext(t.Context(), []byte(`{"type":"inline","tag":"geo","rules":[`+snapshot.rule+`]}`), &config))
		set, err := R.NewLocalRuleSet(t.Context(), nil, "geo", config)
		require.NoError(t, err)
		state := &inbound.localBypassRules
		state.addRouteSets([]adapter.RuleSet{set})
		require.NoError(t, inbound.refreshRuleSetsLocked(false, false))
		if snapshot.want == "" {
			require.Empty(t, state.policy)
		} else {
			require.Len(t, state.policy, 1)
			require.Equal(t, snapshot.want, state.policy[0].Prefix.String())
		}
	}
}

func TestStaticPortPolicyMatchesOrderedRouter(t *testing.T) {
	rules := packetTestRules(t, nil,
		`{"inbound":"elsewhere","port":443,"action":"bypass"}`,
		`{"network":"udp","port":443,"action":"reject","method":"drop"}`,
		`{"port_range":["52:54","442:444"],"action":"bypass"}`)
	var scope commonEBPF.ActionScope
	compilePacketPolicy(rules, "in", true, true).apply(&scope, false, true)
	for _, network := range []string{"tcp", "udp"} {
		for _, port := range []uint16{51, 52, 53, 54, 55, 441, 442, 443, 444, 445} {
			metadata := adapter.InboundContext{Inbound: "in", Network: network, Destination: M.Socksaddr{Addr: netip.MustParseAddr("203.0.113.1"), Port: port}}
			var matched, drop bool
			for _, rule := range rules {
				metadata.ResetRuleCache()
				if rule.Match(&metadata) {
					matched = true
					_, drop = rule.Action().(*R.RuleActionReject)
					break
				}
			}
			count := 0
			for _, d := range scope.DestinationPort {
				if d.Port != port || (d.Protocol == commonEBPF.ProtocolTCP) != (network == "tcp") {
					continue
				}
				count++
				require.Equal(t, drop, d.DropIfSelected, "%s/%d", network, port)
			}
			// Inbound DNS policy always handles port 53 first.
			if matched && port != 53 {
				require.Equal(t, 1, count, "%s/%d", network, port)
			} else {
				require.Zero(t, count, "%s/%d", network, port)
			}
		}
	}
}

func TestStaticPacketMappedPrefix(t *testing.T) {
	for _, prefix := range []string{"::ffff:0:0/96", "::ffff:203.0.113.0/120", "::ffff:203.0.113.1/128"} {
		for _, field := range []string{"ip_cidr", "source_ip_cidr"} {
			rules := packetTestRules(t, nil, `{"`+field+`":["192.0.2.0/24","`+prefix+`"],"action":"bypass"}`)
			endpoint := M.ParseSocksaddr("203.0.113.1:443")
			require.False(t, rules[0].Match(&adapter.InboundContext{Source: endpoint, Destination: endpoint, Network: "tcp"}))
			p := compilePacketPolicy(rules, "in", true, true)
			require.Empty(t, p.destinations)
			require.Empty(t, p.sources)
		}
	}
}

func TestStaticPacketDistinctPortBudget(t *testing.T) {
	rules := packetTestRules(t, nil,
		`{"port_range":["1000:2499","1500:2499"],"port":[1000,2000],"action":"bypass"}`,
		`{"port_range":"1000:2499","action":"reject","method":"drop"}`,
		`{"port_range":"2499:2600","action":"bypass"}`)
	p := compilePacketPolicy(rules, "in", true, true)
	require.Equal(t, []int{3000, 3202}, p.portEnds)
	for _, entry := range p.ports {
		require.False(t, entry.DropIfSelected)
	}
	var scope commonEBPF.ActionScope
	appendPortDecisions(&scope, []portRange{{Start: 1000, End: 1500}}, dnsModeHijack, true, true)
	p.apply(&scope, false, true)
	require.Len(t, scope.DestinationPort, 3204)
}

func TestStaticPacketTransportBarriers(t *testing.T) {
	for _, first := range []string{
		`{"network":"udp","action":"sniff"}`,
		`{"network":"udp","domain_suffix":"example.org","action":"route","outbound":"out"}`,
		`{"network":"udp","ip_cidr":"192.0.2.0/24","action":"bypass"}`,
		`{"network":"udp","port_range":"1:65535","action":"bypass"}`,
		`{"network":"udp","port":80,"action":"reject"}`,
	} {
		rules := packetTestRules(t, nil, first, `{"port":443,"action":"bypass"}`, `{"ip_cidr":"203.0.113.0/24","action":"bypass"}`, `{"port":80,"action":"bypass"}`)
		p := compilePacketPolicy(rules, "in", true, true)
		require.Empty(t, p.destinations, first)
		require.Len(t, p.ports, 1, first)
		require.EqualValues(t, commonEBPF.ProtocolTCP, p.ports[0].Protocol)
		require.EqualValues(t, 443, p.ports[0].Port)
		require.NotEmpty(t, p.udpStop)
	}
	for _, first := range []string{`{"network":"tcp","action":"sniff"}`, `{"network":"tcp","port":80,"action":"sniff"}`} {
		p := compilePacketPolicy(packetTestRules(t, nil, first, `{"port":443,"action":"bypass"}`), "in", true, true)
		require.Len(t, p.ports, 1)
		require.EqualValues(t, commonEBPF.ProtocolUDP, p.ports[0].Protocol)
	}
}

func TestRouteSetSubscriptionsOnRestart(t *testing.T) {
	newSet := func(tag string) adapter.RuleSet {
		var config option.RuleSet
		require.NoError(t, json.UnmarshalContext(t.Context(), []byte(`{"type":"inline","tag":"geo","rules":[{"ip_cidr":"192.0.2.1/32"}]}`), &config))
		set, err := R.NewLocalRuleSet(t.Context(), nil, tag, config)
		require.NoError(t, err)
		return set
	}
	explicit, first, next := newSet("explicit"), newSet("first"), newSet("next")
	state := bypassRuleSetState{ruleSets: []adapter.RuleSet{explicit}}
	state.addRouteSets([]adapter.RuleSet{explicit, first, first})
	require.Equal(t, 1, state.routeSetCount)
	require.Equal(t, []adapter.RuleSet{explicit, first}, state.ruleSets)
	state.addRouteSets([]adapter.RuleSet{next})
	require.Equal(t, []adapter.RuleSet{explicit, next}, state.ruleSets)
	state.addRouteSets(nil)
	require.Zero(t, state.routeSetCount)
	require.Equal(t, []adapter.RuleSet{explicit}, state.ruleSets)
}
