//go:build with_ebpf && (linux || android)

package ebpf

import (
	"time"
)

const (
	udpNATPendingReleaseCapacity = 1024
	udpNATPendingReleaseTTL      = 5 * time.Second
)

// ReleaseSocket closes the local-cgroup UDP session associated with a socket
// cookie. A bounded short-lived pending set covers the race where sock_release
// reaches userspace before the redirected datagram creates its NAT session.
// TC and shared sessions are deliberately excluded: they keep deadline-based
// cleanup and do not install a cgroup socket-release observer.
func (s *udpNATService) ReleaseSocket(socketCookie uint64) {
	if s == nil || socketCookie == 0 || s.closed.Load() {
		return
	}
	s.socketReleaseEvents.Add(1)
	now := time.Now()
	s.releaseAccess.Lock()
	conn := s.releaseConnections[socketCookie]
	if conn != nil {
		delete(s.releaseConnections, socketCookie)
		s.socketReleaseMatched.Add(1)
	} else {
		for cookie, expiry := range s.pendingReleases {
			if !expiry.After(now) {
				delete(s.pendingReleases, cookie)
			}
		}
		if len(s.pendingReleases) < udpNATPendingReleaseCapacity {
			s.pendingReleases[socketCookie] = now.Add(udpNATPendingReleaseTTL)
		} else {
			s.pendingReleaseCapacityRejected.Add(1)
		}
	}
	s.releaseAccess.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

func (s *udpNATService) registerReleaseConnection(conn *udpNATConn) bool {
	if conn == nil || conn.key.Scope != udpSessionScopeLocalCgroup || conn.key.SocketCookie == 0 {
		return true
	}
	now := time.Now()
	s.releaseAccess.Lock()
	expiry, released := s.pendingReleases[conn.key.SocketCookie]
	if released {
		delete(s.pendingReleases, conn.key.SocketCookie)
		released = expiry.After(now)
	}
	if !released {
		s.releaseConnections[conn.key.SocketCookie] = conn
	}
	s.releaseAccess.Unlock()
	return !released
}

func (s *udpNATService) unregisterReleaseConnection(conn *udpNATConn) {
	if conn == nil || conn.key.Scope != udpSessionScopeLocalCgroup || conn.key.SocketCookie == 0 {
		return
	}
	s.releaseAccess.Lock()
	if s.releaseConnections[conn.key.SocketCookie] == conn {
		delete(s.releaseConnections, conn.key.SocketCookie)
	}
	s.releaseAccess.Unlock()
}
