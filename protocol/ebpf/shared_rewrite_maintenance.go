//go:build with_ebpf && (linux || android)

package ebpf

import (
	"context"
)

func (s *sharedRewrite) startFlowJanitor() {
	s.janitorAccess.Lock()
	defer s.janitorAccess.Unlock()
	if s.janitorCancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(s.inbound.ctx)
	done := make(chan struct{})
	s.janitorCancel = cancel
	s.janitorDone = done
	go s.runFlowJanitor(ctx, done)
}

func (s *sharedRewrite) stopFlowJanitor() {
	s.janitorAccess.Lock()
	if s.janitorCancel == nil {
		s.janitorAccess.Unlock()
		return
	}
	cancel := s.janitorCancel
	done := s.janitorDone
	s.janitorCancel = nil
	s.janitorDone = nil
	s.janitorAccess.Unlock()
	cancel()
	<-done
}

func (s *sharedRewrite) runFlowJanitor(ctx context.Context, done chan<- struct{}) {
	defer close(done)

	options := s.inbound.flowMaintenanceOptions()
	options.Shared = s.sharedBackendInstance
	options.SharedEnabled = func() bool {
		plane := s.dataPlaneInstance()
		return plane != nil && plane.State().Enabled
	}
	options.OnSharedError = func(err error) { s.janitorWarnings.warn(s.inbound.logger, err) }
	options.OnSharedPressure = s.inbound.pressureLogger("shared_map_pressure")
	s.inbound.flowMaintenance.Run(ctx, options)
}
