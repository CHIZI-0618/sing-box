package dialer

import (
	"net"
	"sync"
	"sync/atomic"
)

// A lazy dial can finish after Close. Only the writer publishes a socket,
// and only one of the writer or Close takes responsibility for releasing it.
type slowOpenLifecycle struct {
	closeAccess  sync.Mutex
	closed       bool
	tcpClosed    atomic.Bool
	closeHandler atomic.Value // func(*net.TCPConn)
}

func (c *slowOpenConn) publishTCP(conn *net.TCPConn) bool {
	c.closeAccess.Lock()
	closed := c.closed
	if !closed {
		c.conn.Store(conn)
	}
	c.closeAccess.Unlock()
	if closed {
		c.closeTCP(conn)
	}
	return !closed
}

func (c *slowOpenConn) stopTCP() *net.TCPConn {
	c.closeAccess.Lock()
	defer c.closeAccess.Unlock()
	c.closed = true
	return c.conn.Load()
}

func (c *slowOpenConn) setCloseHandler(handler func(*net.TCPConn)) {
	c.closeHandler.Store(handler)
}

func (c *slowOpenConn) closeTCP(conn *net.TCPConn) {
	if c.tcpClosed.Swap(true) {
		return
	}
	if handler, loaded := c.closeHandler.Load().(func(*net.TCPConn)); loaded {
		handler(conn)
	}
	_ = conn.Close()
}
