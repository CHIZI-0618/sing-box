//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/sing-box/adapter"
	R "github.com/sagernet/sing-box/route/rule"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/x/list"
	"go4.org/netipx"
)

// Each scope owns its callbacks, expected generation, confirmed generation and
// retry state. A failed apply never advances the confirmed policy.
type bypassRuleSetState struct {
	routeSets                                  []string
	explicit                                   []commonEBPF.CIDRDecision
	ruleSets                                   []adapter.RuleSet
	callbacks                                  []*list.Element[adapter.RuleSetUpdateCallback]
	started                                    bool
	policy, expectedPolicy                     []commonEBPF.CIDRDecision
	policyVersion, expectedVersion, retryCount uint64
	generation, appliedGeneration              uint64
	dirty                                      bool
	needsRetry, inconsistent                   bool
	tc, cgroup, shared                         bypassRuleSetBackendVersion
}

type bypassRuleSetBackendVersion struct {
	version uint64
	known   bool
}

type destinationDecisionApply func([]commonEBPF.CIDRDecision) (bool, error)
type bypassPolicyBackend struct {
	name            string
	apply           destinationDecisionApply
	requiresRebuild func() bool
	state           *bypassRuleSetBackendVersion
}
type bypassCIDRAppliedBackend struct {
	name   string
	revert func() error
}

func (i *Inbound) policyBackends(shared bool) []bypassPolicyBackend {
	var targets []bypassPolicyBackend
	if shared {
		if backend := i.tcBackend(); i.sharedSocketAssignEnabled() && backend != nil {
			targets = append(targets, bypassPolicyBackend{"TC", backend.UpdateSharedDestinationDecisions, backend.RequiresRebuild, &i.sharedBypassRules.tc})
		}
		if runtime := i.sharedRewriteInstance(); i.sharedRewriteEnabled() && runtime != nil {
			if backend := runtime.sharedBackendInstance(); backend != nil {
				targets = append(targets, bypassPolicyBackend{"packet_rewrite", backend.UpdateDestinationDecisions, backend.RequiresRebuild, &i.sharedBypassRules.shared})
			}
		}
	} else {
		if backend := i.tcBackend(); i.localSocketAssignEnabled() && backend != nil {
			targets = append(targets, bypassPolicyBackend{"TC", backend.UpdateLocalDestinationDecisions, backend.RequiresRebuild, &i.localBypassRules.tc})
		}
		if backend := i.cgroupBackendInstance(); i.localCgroupEnabled() && backend != nil {
			targets = append(targets, bypassPolicyBackend{"cgroup", backend.UpdateDestinationDecisions, backend.RequiresRebuild, &i.localBypassRules.cgroup})
		}
	}
	return targets
}

func (i *Inbound) ruleSetScope(shared bool) (*bypassRuleSetState, string, []commonEBPF.CIDRDecision) {
	if shared {
		return &i.sharedBypassRules, "shared.bypass_rule_set", i.sharedInitialDestinations
	}
	return &i.localBypassRules, "local.bypass_rule_set", i.localInitialDestinations
}

func (i *Inbound) startBypassRuleSets() error {
	i.bypassRuleSetAccess.Lock()
	for _, shared := range []bool{false, true} {
		state, _, _ := i.ruleSetScope(shared)
		if state.started {
			continue
		}
		for _, ruleSet := range state.ruleSets {
			ruleSet.IncRef()
			state.callbacks = append(state.callbacks, ruleSet.RegisterCallback(func(adapter.RuleSet) { i.updateRuleSet(shared) }))
		}
		state.started = true
		if err := i.refreshRuleSetsLocked(shared, true); err != nil {
			i.stopBypassRuleSetsLocked()
			i.bypassRuleSetAccess.Unlock()
			return err
		}
	}
	i.startBypassRuleSetWorkerLocked()
	i.bypassRuleSetAccess.Unlock()
	return nil
}

func (i *Inbound) stopBypassRuleSets() {
	i.stopBypassRuleSetWorker()
	i.bypassRuleSetAccess.Lock()
	defer i.bypassRuleSetAccess.Unlock()
	i.stopBypassRuleSetsLocked()
}

func (i *Inbound) startBypassRuleSetWorkerLocked() {
	if i.policyCancel != nil || i.policyWake == nil {
		return
	}
	if len(i.localBypassRules.ruleSets) == 0 && len(i.sharedBypassRules.ruleSets) == 0 {
		return
	}
	ctx, cancel := context.WithCancel(i.ctx)
	i.policyCancel = cancel
	i.policyDone = make(chan struct{})
	go i.bypassRuleSetWorker(ctx, i.policyDone)
}

func (i *Inbound) stopBypassRuleSetWorker() {
	i.bypassRuleSetAccess.Lock()
	cancel, done := i.policyCancel, i.policyDone
	i.policyCancel = nil
	i.policyDone = nil
	i.bypassRuleSetAccess.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

func (i *Inbound) bypassRuleSetWorker(ctx context.Context, done chan struct{}) {
	defer close(done)
	for {
		select {
		case <-ctx.Done():
			return
		case <-i.policyWake:
			i.refreshDirtyRuleSets()
		}
	}
}

func (i *Inbound) refreshDirtyRuleSets() {
	i.bypassRuleSetAccess.Lock()
	defer i.bypassRuleSetAccess.Unlock()
	for _, shared := range []bool{false, true} {
		state, name, _ := i.ruleSetScope(shared)
		if !state.started || !state.dirty {
			continue
		}
		state.dirty = false
		if err := i.refreshRuleSetsLocked(shared, false); err != nil {
			state.needsRetry = true
			i.policyWarnings.warn(i.logger, "refresh ", name, ": ", err)
			i.notifyTCInterfaceUpdate()
		}
	}
}
func (i *Inbound) stopBypassRuleSetsLocked() {
	for _, state := range []*bypassRuleSetState{&i.localBypassRules, &i.sharedBypassRules} {
		if !state.started {
			continue
		}
		for index, ruleSet := range state.ruleSets {
			ruleSet.UnregisterCallback(state.callbacks[index])
			ruleSet.DecRef()
		}
		state.callbacks = nil
		state.started = false
	}
}

func (i *Inbound) updateBypassRuleSet(adapter.RuleSet)       { i.updateRuleSet(false) }
func (i *Inbound) updateSharedBypassRuleSet(adapter.RuleSet) { i.updateRuleSet(true) }
func (i *Inbound) updateRuleSet(shared bool) {
	i.bypassRuleSetAccess.Lock()
	state, _, _ := i.ruleSetScope(shared)
	if !state.started {
		i.bypassRuleSetAccess.Unlock()
		return
	}
	state.generation++
	state.dirty = true
	i.bypassRuleSetAccess.Unlock()
	select {
	case i.policyWake <- struct{}{}:
	default:
	}
}

func (i *Inbound) retryBypassRuleSetIfNeededLocked() tcSharedRewriteOutcome {
	i.bypassRuleSetAccess.Lock()
	defer i.bypassRuleSetAccess.Unlock()
	return max(i.retryRuleSetLocked(false), i.retryRuleSetLocked(true))
}
func (i *Inbound) retryLocalBypassRuleSetIfNeededLocked() tcSharedRewriteOutcome {
	return i.retryRuleSetLocked(false)
}
func (i *Inbound) retryRuleSetLocked(shared bool) tcSharedRewriteOutcome {
	state, name, _ := i.ruleSetScope(shared)
	if !state.started {
		return tcSharedRewriteSettled
	}
	requiresRebuild := func() bool {
		for _, backend := range i.policyBackends(shared) {
			if backend.requiresRebuild() {
				return true
			}
		}
		return false
	}
	if requiresRebuild() {
		state.needsRetry = false
		return tcSharedRewriteUnrecoverable
	}
	if !state.needsRetry {
		return tcSharedRewriteSettled
	}
	state.retryCount++
	if err := i.refreshRuleSetsLocked(shared, false); err != nil {
		i.policyWarnings.warn(i.logger, "retry ", name, ": ", err)
		if requiresRebuild() {
			state.needsRetry = false
			return tcSharedRewriteUnrecoverable
		}
		return tcSharedRewriteRecoverable
	}
	state.needsRetry = false
	return tcSharedRewriteSettled
}

func (i *Inbound) refreshBypassRuleSetsLocked(startup bool) error {
	return i.refreshRuleSetsLocked(false, startup)
}
func (i *Inbound) refreshSharedBypassRuleSetsLocked(startup bool) error {
	return i.refreshRuleSetsLocked(true, startup)
}
func (i *Inbound) refreshRuleSetsLocked(shared, startup bool) error {
	state, name, initial := i.ruleSetScope(shared)
	var explicit, routes []*netipx.IPSet
	for _, ruleSet := range state.ruleSets {
		if slices.Contains(state.routeSets, ruleSet.Name()) {
			if pure, ok := R.StaticDestinationIPSets(ruleSet); ok {
				routes = append(routes, pure...)
			} else if i.logger != nil {
				i.logger.Debug("skip non-static route bypass rule-set: ", ruleSet.Name())
			}
			continue
		}
		ipSets := ruleSet.ExtractIPSet()
		if startup && len(ipSets) == 0 {
			i.logger.Warn(name, ": no destination IP CIDR rules found in rule-set: ", ruleSet.Name())
		}
		explicit = append(explicit, ipSets...)
	}
	// Keep the explicit inputs for rollback without cloning a large
	// builder or re-reading a file-backed set at a different revision.
	optional := len(routes) != 0 || len(initial) > len(state.explicit) && len(i.preMatch.destinations) != 0
	policy, err := destinationSnapshot(append(explicit, routes...), initial, state.policy)
	if err != nil {
		return err
	}
	err = i.applyRuleSetPolicyLocked(shared, policy)
	if optional && errors.Is(err, commonEBPF.ErrPolicyCapacity) && !state.inconsistent {
		policy, err = destinationSnapshot(explicit, state.explicit, state.policy)
		if err == nil {
			err = i.applyRuleSetPolicyLocked(shared, policy)
		}
		if err == nil && i.logger != nil {
			i.logger.Warn(name, ": route prefixes exceed map capacity, using explicit bypass policy")
		}
	}
	if err != nil {
		return err
	}
	state.needsRetry = false
	state.appliedGeneration = state.generation
	return nil
}

func revertBypassCIDRBackends(applied []bypassCIDRAppliedBackend, warn func(string, error)) []string {
	var failed []string
	for index := len(applied) - 1; index >= 0; index-- {
		if err := applied[index].revert(); err != nil {
			failed = append(failed, applied[index].name)
			warn(applied[index].name, err)
		}
	}
	return failed
}
func (i *Inbound) applyBypassCIDRPolicyLocked(policy []commonEBPF.CIDRDecision) error {
	return i.applyRuleSetPolicyLocked(false, policy)
}
func (i *Inbound) applySharedBypassCIDRPolicyLocked(policy []commonEBPF.CIDRDecision) error {
	return i.applyRuleSetPolicyLocked(true, policy)
}
func (i *Inbound) applyRuleSetPolicyLocked(shared bool, policy []commonEBPF.CIDRDecision) error {
	state, name, _ := i.ruleSetScope(shared)
	var previous *[]commonEBPF.CIDRDecision
	if shared {
		// Publish before looking up backends so a concurrent prepare never
		// needs to acquire bypassRuleSetAccess under its own runtime lock.
		previous = i.sharedDestinationPolicy.Swap(&policy)
	}
	targets := i.policyBackends(shared)
	var err error
	if shared && len(targets) == 0 && len(policy) > 0 {
		// A dormant shared backend must be able to start from this snapshot.
		_, err = commonEBPF.CompileActionPolicy(commonEBPF.ActionPolicy{Shared: commonEBPF.ActionScope{DestinationCIDR: policy}})
	}
	if err == nil {
		err = i.applyRuleSetPolicyToBackends(state, name, policy, targets)
	}
	if err != nil && shared {
		i.sharedDestinationPolicy.Store(previous)
	}
	return err
}

func (i *Inbound) sharedStartingPolicy() ([]commonEBPF.CIDRDecision, error) {
	if policy := i.sharedDestinationPolicy.Load(); policy != nil {
		return *policy, nil
	}
	return destinationSnapshot(nil, i.sharedInitialDestinations, nil)
}

func (i *Inbound) applyRuleSetPolicyToBackends(state *bypassRuleSetState, name string, policy []commonEBPF.CIDRDecision, targets []bypassPolicyBackend) error {
	if (state.expectedPolicy == nil) != (policy == nil) || !slices.Equal(state.expectedPolicy, policy) {
		state.expectedVersion++
	}
	state.expectedPolicy = policy
	var applied []bypassCIDRAppliedBackend
	for _, backend := range targets {
		if _, err := backend.apply(policy); err != nil {
			if backend.requiresRebuild() {
				backend.state.known = false
				state.inconsistent = true
			}
			failed := revertBypassCIDRBackends(applied, func(target string, err error) {
				i.policyWarnings.warn(i.logger, name, ": revert ", target, ": ", err)
			})
			if len(failed) > 0 {
				state.inconsistent = true
				return E.Cause(err, name+" left inconsistent on: "+strings.Join(failed, ", "))
			}
			return err
		}
		*backend.state = bypassRuleSetBackendVersion{version: state.expectedVersion, known: true}
		applied = append(applied, bypassCIDRAppliedBackend{name: backend.name, revert: func() error {
			if _, err := backend.apply(state.policy); err != nil {
				backend.state.known = false
				return err
			}
			*backend.state = bypassRuleSetBackendVersion{version: state.policyVersion, known: true}
			return nil
		}})
	}
	state.policy, state.policyVersion = policy, state.expectedVersion
	state.inconsistent = false
	return nil
}

// Reuse the last confirmed static snapshot only after an exact comparison.
// Always pass the result through backend reconciliation, including on retries.
func destinationSnapshot(sets []*netipx.IPSet, static, confirmed []commonEBPF.CIDRDecision) ([]commonEBPF.CIDRDecision, error) {
	if len(sets) == 0 && confirmed != nil && slices.Equal(static, confirmed) {
		return confirmed, nil
	}
	var builder netipx.IPSetBuilder
	// Leave the first normalized set out of the builder. In the common
	// case only the small static policy needs sorting and normalization.
	var primary *netipx.IPSet
	for _, set := range sets {
		if primary == nil {
			primary = set
		} else {
			builder.AddSet(set)
		}
	}
	for _, decision := range static {
		if decision.Action != commonEBPF.DecisionPass || !decision.Prefix.IsValid() {
			return nil, E.New("invalid eBPF destination pass decision")
		}
		builder.AddPrefix(decision.Prefix.Masked())
	}
	set, err := builder.IPSet()
	if err != nil {
		return nil, E.Cause(err, "compile eBPF bypass CIDR decisions")
	}
	var ranges []netipx.IPRange
	if primary != nil {
		ranges = primary.Ranges()
	}
	return destinationPassRanges(ranges, set.Ranges()), nil
}

// Merge two sorted, disjoint-within-each-set range lists as they are
// expanded. Coalesce adjacent ranges too, so the result has the same
// minimal prefix cover as IPSetBuilder, including at map capacity.
func destinationPassRanges(a, b []netipx.IPRange) []commonEBPF.CIDRDecision {
	decisions := make([]commonEBPF.CIDRDecision, 0, len(a)+len(b))
	var prefixes []netip.Prefix
	var pending netipx.IPRange
	flush := func() {
		prefixes = pending.AppendPrefixes(prefixes[:0])
		for _, prefix := range prefixes {
			decisions = append(decisions, commonEBPF.CIDRDecision{Prefix: prefix, Action: commonEBPF.DecisionPass})
		}
	}
	for len(a)+len(b) > 0 {
		if len(a) == 0 || len(b) > 0 && b[0].From().Less(a[0].From()) {
			a, b = b, a
		}
		next := a[0]
		a = a[1:]
		if pending.IsValid() {
			if pending.Overlaps(next) || pending.To().Next() == next.From() {
				if pending.To().Less(next.To()) {
					pending = netipx.IPRangeFrom(pending.From(), next.To())
				}
				continue
			}
			flush()
		}
		pending = next
	}
	if pending.IsValid() {
		flush()
	}
	return decisions
}
