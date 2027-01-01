package dialer

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type slowOpenConn struct {
	closeAccess sync.Mutex
	dialer      *DefaultDialer
	dialFunc    func(ctx context.Context, network string, address string, payload []byte) (net.Conn, error)
	ctx         context.Context
	cancel      context.CancelFunc
	netns       string
	network     string
	destination M.Socksaddr
	conn        common.TypedValue[net.Conn]
	create      chan struct{}
	done        chan struct{}
	access      sync.Mutex
	closeOnce   sync.Once
	err         error
}

func (d *DefaultDialer) newSlowOpenConn(ctx context.Context, network string, destination M.Socksaddr) *slowOpenConn {
	dialCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	return &slowOpenConn{
		dialer:      d,
		ctx:         dialCtx,
		cancel:      cancel,
		netns:       d.netns,
		network:     network,
		destination: destination,
		create:      make(chan struct{}),
		done:        make(chan struct{}),
	}
}

func (c *slowOpenConn) Read(b []byte) (n int, err error) {
	conn := c.conn.Load()
	if conn != nil {
		return conn.Read(b)
	}
	select {
	case <-c.create:
		if c.err != nil {
			return 0, c.err
		}
		return c.conn.Load().Read(b)
	case <-c.done:
		return 0, os.ErrClosed
	}
}

func (c *slowOpenConn) Write(b []byte) (n int, err error) {
	tcpConn := c.conn.Load()
	if tcpConn != nil {
		return tcpConn.Write(b)
	}
	c.access.Lock()
	defer c.access.Unlock()
	select {
	case <-c.create:
		if c.err != nil {
			return 0, c.err
		}
		return c.conn.Load().Write(b)
	case <-c.done:
		return 0, os.ErrClosed
	default:
	}
	conn, err := listener.ListenNetworkNamespace[net.Conn](c.ctx, c.netns, func() (net.Conn, error) {
		if c.dialFunc != nil {
			return c.dialFunc(c.ctx, c.network, c.destination.String(), b)
		}
		dialer, err := c.dialer.dialerFor(N.NetworkTCP, c.destination.IsIPv6())
		if err != nil {
			return nil, err
		}
		return dialer.DialContext(c.ctx, c.network, c.destination.String(), b)
	})
	if err != nil {
		c.err = err
	} else {
		n = len(b)
		// Publish the final owner (including any Close wrapper) atomically
		// with respect to Close. Never hold the lock while closing a socket.
		c.closeAccess.Lock()
		select {
		case <-c.done:
			c.closeAccess.Unlock()
			_ = conn.Close()
			err = os.ErrClosed
			c.err = err
		default:
			c.conn.Store(conn)
			c.closeAccess.Unlock()
		}
	}
	close(c.create)
	return
}

func (c *slowOpenConn) Close() error {
	c.closeOnce.Do(func() {
		c.closeAccess.Lock()
		close(c.done)
		conn := c.conn.Load()
		c.closeAccess.Unlock()
		c.cancel()
		if conn != nil {
			_ = conn.Close()
		}
	})
	return nil
}

func (c *slowOpenConn) LocalAddr() net.Addr {
	conn := c.conn.Load()
	if conn == nil {
		return M.Socksaddr{}
	}
	return conn.LocalAddr()
}

func (c *slowOpenConn) RemoteAddr() net.Addr {
	conn := c.conn.Load()
	if conn == nil {
		return M.Socksaddr{}
	}
	return conn.RemoteAddr()
}

func (c *slowOpenConn) SetDeadline(t time.Time) error {
	conn := c.conn.Load()
	if conn == nil {
		return os.ErrInvalid
	}
	return conn.SetDeadline(t)
}

func (c *slowOpenConn) SetReadDeadline(t time.Time) error {
	conn := c.conn.Load()
	if conn == nil {
		return os.ErrInvalid
	}
	return conn.SetReadDeadline(t)
}

func (c *slowOpenConn) SetWriteDeadline(t time.Time) error {
	conn := c.conn.Load()
	if conn == nil {
		return os.ErrInvalid
	}
	return conn.SetWriteDeadline(t)
}

func (c *slowOpenConn) Upstream() any {
	return c.conn.Load()
}

func (c *slowOpenConn) ReaderReplaceable() bool {
	return c.conn.Load() != nil
}

func (c *slowOpenConn) WriterReplaceable() bool {
	return c.conn.Load() != nil
}

func (c *slowOpenConn) NeedHandshake() bool {
	return c.conn.Load() == nil
}

func (c *slowOpenConn) WriteTo(w io.Writer) (n int64, err error) {
	conn := c.conn.Load()
	if conn == nil {
		select {
		case <-c.create:
			if c.err != nil {
				return 0, c.err
			}
			conn = c.conn.Load()
		case <-c.done:
			// Ordinary lazy dials finish an unstarted copy without an error.
			// A tracked dial must report interruption to its owner.
			if c.dialFunc == nil {
				return 0, nil
			}
			return 0, os.ErrClosed
		}
	}
	return bufio.Copy(w, conn)
}
