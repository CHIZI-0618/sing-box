//go:build with_ebpf && (linux || android)

package ebpf

import (
	"fmt"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
)

func (i *Inbound) logTCRuntime(network, defaultInterface, localInterface string, dataPlane tcRuntime, backend *commonEBPF.TCBackend) {
	tcNetworkInfo := commonEBPF.TCNetworkInfo{}
	if dataPlane != nil {
		tcNetworkInfo = dataPlane.TCDiagnostics().NetworkInfo
	}
	tcFields := map[string]any{
		"local_data_plane": func() string {
			if !i.dataPlanes.localEnabled() {
				return "off"
			}
			return i.dataPlanes.local.String()
		}(),
		"shared_data_plane": func() string {
			if !i.dataPlanes.sharedEnabled() {
				return "off"
			}
			return i.dataPlanes.shared.String()
		}(),
		"network":          network,
		"local_ipv6":       i.localIPv6,
		"shared_ipv6":      i.sharedIPv6,
		"process_tracking": i.processTrackingMode(),
		"tc_priority":      i.tcPriority,
	}
	if selfBypass := i.selfBypassDiagnostics(); selfBypass.DecisionBackend != "" {
		tcFields["self_bypass_decision"] = selfBypass.DecisionBackend
		tcFields["self_bypass_producer"] = selfBypass.ProducerBackend
		tcFields["self_bypass_visibility"] = selfBypass.VisibilityBackend
		tcFields["self_bypass_cleanup"] = selfBypass.CleanupBackend
		tcFields["self_bypass_attachment"] = selfBypass.AttachmentBackend
		tcFields["self_bypass_reclaim"] = selfBypass.ReclaimBackend
	}
	if i.dataPlanes.sharedEnabled() {
		tcFields["shared_allow_default_upstream_interface"] = i.sharedOptions.AllowDefaultUpstreamInterface
	}
	if defaultInterface != "" {
		tcFields["default_interface"] = defaultInterface
	}
	if localInterface != "" {
		tcFields["local_interface"] = localInterface
	}
	if len(i.sharedOptions.Interface) > 0 {
		tcFields["shared_interfaces"] = i.sharedOptions.Interface
	}
	if listeners := i.tcListeners.String(); listeners != "" {
		tcFields["tc_listeners"] = listeners
	}
	var attachments []commonEBPF.AttachmentInfo
	if dataPlane != nil {
		attachments = append(attachments, dataPlane.AttachmentDiagnostics()...)
	}
	if shared := i.sharedRewriteInstance(); shared != nil {
		if sharedDataPlane := shared.dataPlaneInstance(); sharedDataPlane != nil {
			attachments = append(attachments, sharedDataPlane.AttachmentDiagnostics()...)
		}
	}
	if len(attachments) > 0 {
		tcFields["attachments"] = attachments
	}
	if shared := i.sharedRewriteInstance(); shared != nil {
		if listeners := shared.listeners.String(); listeners != "" {
			tcFields["shared_rewrite_listeners"] = listeners
		}
	}
	if backend != nil {
		tcFields["tcp_listener_lookup"] = backend.TCPListenerLookupMode()
		udpLookup := backend.UDPListenerLookupMode()
		udpFallback := ""
		if dataPlane != nil {
			tcDiagnostics := dataPlane.TCDiagnostics()
			if tcDiagnostics.UDPListenerLookupMode != "" {
				udpLookup = tcDiagnostics.UDPListenerLookupMode
			}
			udpFallback = tcDiagnostics.UDPListenerLookupFallback
		}
		tcFields["udp_listener_lookup"] = udpLookup
		if udpFallback != "" {
			tcFields["udp_listener_lookup_fallback"] = udpFallback
		}
	}
	if tcNetworkInfo.Namespace != "" {
		tcFields["tc_namespace"] = "owned"
	}
	if tcNetworkInfo.DeliveryInterface != "" {
		tcFields["delivery_interface"] = tcNetworkInfo.DeliveryInterface
	}
	if tcNetworkInfo.RoutingMark != 0 {
		tcFields["routing_mark"] = fmt.Sprintf("0x%x", tcNetworkInfo.RoutingMark)
	}
	if tcNetworkInfo.RoutingTable != 0 {
		tcFields["routing_table"] = tcNetworkInfo.RoutingTable
	}
	if tcNetworkInfo.RoutingPriority != 0 {
		tcFields["routing_priority"] = tcNetworkInfo.RoutingPriority
	}
	i.logger.Debug("eBPF ", ebpfStructuredEvent("tc_runtime", tcFields))
}

func (i *Inbound) logCgroupRuntime(network string, backend *commonEBPF.CgroupBackend) {
	if backend == nil {
		return
	}
	diagnostics := backend.Diagnostics()
	fields := map[string]any{
		"network":               network,
		"ipv6":                  i.cgroupIPv6Enabled(),
		"netns_filter":          backend.NetworkNamespaceCookie() != 0,
		"udp_cleanup":           diagnostics.UDP.CleanupMode,
		"udp_time":              diagnostics.UDPTime,
		"udp_storage":           diagnostics.UDPStorage,
		"userspace_udp_cleanup": diagnostics.UDP.UserspaceCleanupMode,
		"process_tracking":      i.processTrackingMode(),
	}
	if selfBypass := i.selfBypassDiagnostics(); selfBypass.DecisionBackend != "" {
		fields["self_bypass_decision"] = selfBypass.DecisionBackend
		fields["self_bypass_producer"] = selfBypass.ProducerBackend
		fields["self_bypass_visibility"] = selfBypass.VisibilityBackend
		fields["self_bypass_cleanup"] = selfBypass.CleanupBackend
		fields["self_bypass_attachment"] = selfBypass.AttachmentBackend
		fields["self_bypass_reclaim"] = selfBypass.ReclaimBackend
	}
	if cgroup := diagnostics.Path; cgroup != "" {
		fields["cgroup"] = cgroup
	}
	if listeners := i.listeners.String(); listeners != "" {
		fields["listeners"] = listeners
	}
	if len(i.localPolicy.IncludeUID) > 0 {
		fields["uid_include"] = formatUIDRanges(i.localPolicy.IncludeUID)
	}
	if len(i.localPolicy.ExcludeUID) > 0 {
		fields["uid_exclude"] = formatUIDRanges(i.localPolicy.ExcludeUID)
	}
	i.logger.Debug("eBPF ", ebpfStructuredEvent("cgroup_runtime", fields))
}
