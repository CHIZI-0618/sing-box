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
	p.apply(&local, false)
	p.apply(&shared, true)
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
		`{"ip_cidr":"192.0.2.0/24","network":"udp","action":"bypass"}`,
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
		prefixes, pure := R.StaticDestinationPrefixes(p.sets[0])
		require.Equal(t, tc.pure, pure)
		require.Equal(t, tc.pure, len(prefixes) == 1)
	}
}
