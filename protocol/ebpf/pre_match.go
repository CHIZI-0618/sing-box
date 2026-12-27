//go:build with_ebpf && (linux || android)

package ebpf

import (
	"net/netip"
	"slices"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/adapter"
	R "github.com/sagernet/sing-box/route/rule"
	N "github.com/sagernet/sing/common/network"
)

type packetPolicy struct {
	ports        []commonEBPF.PortDecision
	destinations []netip.Prefix
	sources      []netip.Prefix
	sourceMAC    []commonEBPF.MACAddress
	sets         []adapter.RuleSet
}

// Compile only an ordered prefix. An unresolved predicate (including sniff),
// a destination override or any other action can change every later verdict.
func compilePacketPolicy(rules []adapter.Rule, tag string, tcp, udp bool) packetPolicy {
	var p packetPolicy
	for _, rule := range rules {
		match, ok := R.StaticPacketConditions(rule, tag)
		if !ok {
			break
		}
		if !(tcp && match.TCP || udp && match.UDP) {
			continue
		}
		action, ok := rule.Action().(*R.RuleActionBypass)
		if !ok || action.Outbound != "" || action.OverrideAddress.IsValid() || action.OverridePort != 0 {
			break
		}
		if len(match.Ports) > 0 {
			if !p.addPorts(match, tcp, udp) {
				break
			}
			continue
		}
		// The prefix maps have no protocol dimension.
		if tcp && !match.TCP || udp && !match.UDP {
			break
		}
		p.destinations = append(p.destinations, match.Destination...)
		if match.Private {
			// The inbound's private list is broader than ip_is_private
			// (notably 100.64.0.0/10 and 0.0.0.0/8).
			for _, prefix := range eBPFPrivateDestinationPrefixes {
				if !N.IsPublicAddr(prefix.Addr()) && prefix.Addr() != netip.IPv4Unspecified() {
					p.destinations = append(p.destinations, prefix)
				}
			}
		}
		p.sources = append(p.sources, match.Source...)
		if len(match.SourceMAC) > 0 {
			addresses, err := parseSharedMACAddresses("source_mac_address", match.SourceMAC)
			if err != nil {
				break
			}
			p.sourceMAC = append(p.sourceMAC, addresses...)
		}
		p.sets = append(p.sets, match.RuleSets...)
	}
	return p
}

func (p *packetPolicy) addPorts(match R.StaticPacketMatch, tcp, udp bool) bool {
	start := len(p.ports)
	for _, interval := range match.Ports {
		for n := max(1, int(interval[0])); n <= int(interval[1]); n++ {
			// Inbound DNS policy owns port 53 on both transports.
			if n == 53 {
				continue
			}
			if tcp && match.TCP {
				p.ports = append(p.ports, commonEBPF.PortDecision{Protocol: commonEBPF.ProtocolTCP, Port: uint16(n), Action: commonEBPF.DecisionPass})
			}
			if udp && match.UDP {
				p.ports = append(p.ports, commonEBPF.PortDecision{Protocol: commonEBPF.ProtocolUDP, Port: uint16(n), Action: commonEBPF.DecisionPass})
			}
			if len(p.ports) > commonEBPF.TCPolicyPortCapacity {
				p.ports = p.ports[:start]
				return false
			}
		}
	}
	return true
}

func (p packetPolicy) apply(scope *commonEBPF.ActionScope, shared bool) {
	for _, prefix := range p.destinations {
		scope.DestinationCIDR = append(scope.DestinationCIDR, commonEBPF.CIDRDecision{Prefix: prefix, Action: commonEBPF.DecisionPass})
	}
	if shared {
		for _, mac := range p.sourceMAC {
			scope.SourceMAC = append(scope.SourceMAC, commonEBPF.MACDecision{Address: mac, Action: commonEBPF.DecisionPass})
		}
		for _, prefix := range p.sources {
			scope.SourceCIDR = append(scope.SourceCIDR, commonEBPF.CIDRDecision{Prefix: prefix, Action: commonEBPF.DecisionPass})
		}
	}
	if len(p.ports) == 0 {
		return
	}
	type key struct {
		protocol uint8
		port     uint16
	}
	seen := make(map[key]bool, len(scope.DestinationPort)+len(p.ports))
	for _, entry := range scope.DestinationPort {
		seen[key{entry.Protocol, entry.Port}] = true
	}
	for _, entry := range p.ports {
		k := key{entry.Protocol, entry.Port}
		if !seen[k] && len(seen) < commonEBPF.TCPolicyPortCapacity {
			scope.DestinationPort = append(scope.DestinationPort, entry)
			seen[k] = true
		}
	}
}

func (s *bypassRuleSetState) addRouteSets(sets []adapter.RuleSet) {
	for _, set := range sets {
		if slices.ContainsFunc(s.ruleSets, func(existing adapter.RuleSet) bool { return existing.Name() == set.Name() }) {
			continue
		}
		s.ruleSets = append(s.ruleSets, set)
		s.routeSets = append(s.routeSets, set.Name())
	}
}
