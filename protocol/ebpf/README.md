# eBPF inbound

This package adapts sing-ebpf mechanisms to sing-box. User options and traffic
semantics are documented in `docs/configuration/inbound/ebpf.md`.

## Ownership

- `config.go` validates options and builds the data-plane plan. The plan is
  fixed for the inbound lifetime; changing attachments does not change it.
- `lifecycle_*.go` constructs listeners and connects the selected runtimes.
  `interface_*.go` translates network-manager events into reconciliation.
- sing-ebpf owns programs, maps, attachment mechanisms, kernel compatibility,
  routing resources and generic maintenance scheduling. Its runtime snapshots
  describe effective resources without exposing kernel handles.
- sing-box owns DNS/FakeIP integration, rule-set and package policy translation,
  listener metadata, routing, NAT sessions, application logs and API encoding.

Local cgroup/socket assignment and shared packet rewrite/socket assignment
remain independent choices. A lifecycle helper must not require an unrelated
data plane or change the meaning of a user's configuration.

## UDP state

`udp_session_registry.go` provides sharded lookup and generation ownership for
both client tables. The payloads remain separate: cgroup/TC bindings and shared
rewrite flows have different return handles and cleanup obligations.

Acquire a registry shard before a payload lock. Generation claiming, payload
transfer and retirement are serialized by the shard. An old NAT close callback
may retire its own payload but must not remove a replacement generation. Keep
redirect reference updates within that ownership boundary; perform backend
cleanup after collecting the retired handles.

`cgroup_recovery.go` connects the application release reader to sing-ebpf's
`runtime.UDPRecoveryScheduler`. The scheduler owns recovery deadlines, loss
follow-up and bounded scan continuation. NAT notifications remain here. Stop
the reader and join the scheduler before closing the cgroup backend.

## Diagnostics

`adapter/ebpf.go` defines the application diagnostic values once. This package
collects and renders those values; `daemon/started_service_ebpf.go` encodes them
for the API. The daemon and dashboard use the same protobuf schema.

Schema 30 groups path, self-bypass, TC, UDP, recovery and policy state. Removed
protobuf field numbers are reserved. Update the server and dashboard together
when changing the wire contract. Unknown or missing measurements must not be
displayed as healthy zeroes, disabled features or successful recovery.

Lightweight snapshots must not enumerate maps. Deep inspection is cancellable,
uses owned resource IDs and reports collection failures separately from empty
state. Keep packet-path diagnostics free of scans and logs.

## Verification

Run the package and daemon tests with `with_ebpf`, including race checks for
session handover, cleanup and recovery. Also test daemon/dialer builds without
the tag and cross-build Android. For runtime changes, run sing-ebpf's privileged
integration tests and retain Android device coverage for vendor-specific hooks.

After changing the protobuf schema, regenerate Go and dashboard bindings, then
run dashboard tests, type checks, lint and its production build. Generated BPF
objects need regeneration only when their native sources or build inputs change.
