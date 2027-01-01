//go:build with_ebpf && (linux || android)

package ebpf

import (
	"fmt"
	"net/netip"
	"slices"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	R "github.com/sagernet/sing-box/route/rule"
	N "github.com/sagernet/sing/common/network"
)

type packetPolicy struct {
	tcpStop, udpStop string
	rawPorts         int
	ports            []commonEBPF.PortDecision
	portEnds         []int
	destinations     []netip.Prefix
	sources          []netip.Prefix
	sourceMAC        []commonEBPF.MACAddress
	sets             []adapter.RuleSet
}

// A rule can block a later verdict only on a transport it may match.
// Prefix maps have no protocol dimension, so require both the original
// enabled set and the remaining safe transports to be covered.
func compilePacketPolicy(rules []adapter.Rule, tag string, tcp, udp bool) packetPolicy {
	p := packetPolicy{tcpStop: "end", udpStop: "end"}
	if !tcp {
		p.tcpStop = "disabled"
	}
	if !udp {
		p.udpStop = "disabled"
	}
	seen := make(map[portKey]bool)
	var hasDrop bool
	activeTCP, activeUDP := tcp, udp
	for index, rule := range rules {
		if !activeTCP && !activeUDP {
			break
		}
		match, ok := R.StaticPacketConditions(rule, tag)
		onTCP, onUDP := activeTCP && match.TCP, activeUDP && match.UDP
		if !onTCP && !onUDP {
			continue
		}
		stop := func(reason string) {
			detail := fmt.Sprintf("rule[%d] %s", index, reason)
			if onTCP {
				activeTCP = false
				p.tcpStop = detail
			}
			if onUDP {
				activeUDP = false
				p.udpStop = detail
			}
		}
		if !ok {
			stop("unresolved conditions")
			continue
		}
		drop := false
		switch action := rule.Action().(type) {
		case *R.RuleActionBypass:
			if action.Outbound != "" || action.OverrideAddress.IsValid() || action.OverridePort != 0 {
				stop("bypass override")
				continue
			}
		case *R.RuleActionReject:
			if action.Method != C.RuleActionRejectMethodDrop || len(match.Ports) == 0 ||
				len(p.sets)+len(p.sources)+len(p.sourceMAC) != 0 {
				stop("userspace rejection")
				continue
			}
			drop = true
		default:
			stop("userspace action")
			continue
		}
		if len(match.Ports) > 0 {
			if !p.addPorts(match, onTCP, onUDP, drop, seen) {
				stop("port capacity")
			} else if drop {
				hasDrop = true
			}
			continue
		}
		if hasDrop || tcp != onTCP || udp != onUDP {
			stop("unscoped prefix or earlier drop")
			continue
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
				stop("source MAC")
				continue
			}
			p.sourceMAC = append(p.sourceMAC, addresses...)
		}
		p.sets = append(p.sets, match.RuleSets...)
	}
	return p
}

type portKey struct {
	protocol uint8
	port     uint16
}

func (p *packetPolicy) addPorts(match R.StaticPacketMatch, tcp, udp, drop bool, seen map[portKey]bool) bool {
	width := 1
	if tcp && udp {
		width = 2
	}
	ranges := make([]portRange, 0, len(match.Ports))
	for _, pair := range match.Ports {
		p.rawPorts += max(0, int(pair[1])-int(pair[0])+1) * width
		ranges = append(ranges, portRange{Start: pair[0], End: pair[1]})
	}
	ranges = mergePortRanges(ranges)
	var protocols []uint8
	if tcp && match.TCP {
		protocols = append(protocols, commonEBPF.ProtocolTCP)
	}
	if udp && match.UDP {
		protocols = append(protocols, commonEBPF.ProtocolUDP)
	}
	// Reject oversized unions before expanding a single port.
	if nonDNSPortCount(ranges)*len(protocols) > commonEBPF.TCPolicyPortCapacity {
		return false
	}
	action := commonEBPF.DecisionPass
	if drop {
		action = commonEBPF.DecisionIntercept
	}
	start := len(p.ports)
	for _, r := range ranges {
		for n := max(1, int(r.Start)); n <= int(r.End); n++ {
			if n == 53 {
				continue
			}
			for _, proto := range protocols {
				key := portKey{proto, uint16(n)}
				if seen[key] {
					continue
				}
				if len(p.ports) == commonEBPF.TCPolicyPortCapacity {
					p.ports = p.ports[:start]
					return false
				}
				p.ports = append(p.ports, commonEBPF.PortDecision{Protocol: proto, Port: uint16(n), Action: action, DropIfSelected: drop})
			}
		}
	}
	if len(p.ports) > start {
		for _, entry := range p.ports[start:] {
			seen[portKey{entry.Protocol, entry.Port}] = true
		}
		p.portEnds = append(p.portEnds, len(p.ports))
	}
	return true
}

func (p packetPolicy) apply(scope *commonEBPF.ActionScope, shared, allowDrop bool) {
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
	seen := make(map[portKey]bool, len(scope.DestinationPort))
	for _, entry := range scope.DestinationPort {
		seen[portKey{entry.Protocol, entry.Port}] = true
	}
	start := 0
	for _, end := range p.portEnds {
		before := len(scope.DestinationPort)
		for _, entry := range p.ports[start:end] {
			k := portKey{entry.Protocol, entry.Port}
			if seen[k] {
				continue
			}
			// Earlier decisions already shadow later bypasses, even on cgroup.
			if !allowDrop && entry.DropIfSelected {
				continue
			}
			// Inbound selectors consume capacity too. Keep earlier rules
			// intact and never split a range or a TCP/UDP pair.
			if len(scope.DestinationPort) >= commonEBPF.TCPolicyPortCapacity {
				scope.DestinationPort = scope.DestinationPort[:before]
				return
			}
			scope.DestinationPort = append(scope.DestinationPort, entry)
		}
		start = end
	}
}

func (s *bypassRuleSetState) addRouteSets(sets []adapter.RuleSet) {
	// A restart can compile different route rules. Preserve only the
	// explicitly configured subscriptions before rebuilding the suffix.
	s.ruleSets = slices.Delete(s.ruleSets, len(s.ruleSets)-s.routeSetCount, len(s.ruleSets))
	s.routeSetCount = 0
	for _, set := range sets {
		if slices.ContainsFunc(s.ruleSets, func(existing adapter.RuleSet) bool { return existing.Name() == set.Name() }) {
			continue
		}
		s.ruleSets = append(s.ruleSets, set)
		s.routeSetCount++
	}
}
