// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"net"
	"sync"
)

// limitedListener wraps a net.Listener and enforces a cap on the number of
// simultaneously accepted connections via a counting semaphore (buffered
// channel). Calls to Accept block until a slot is available or the listener
// is closed. When the returned connection is closed, its slot is returned to
// the semaphore.
//
// This provides the MaxConnections bound that the go-smtp library does not
// expose natively (chainlink #1080 / issue #1373 L2).
type limitedListener struct {
	net.Listener
	sem  chan struct{}
	done chan struct{}
}

// newLimitedListener wraps l so that at most n connections are active at
// any one time. n must be > 0; callers must enforce this precondition.
func newLimitedListener(l net.Listener, n int) net.Listener {
	return &limitedListener{
		Listener: l,
		sem:      make(chan struct{}, n),
		done:     make(chan struct{}),
	}
}

// Accept acquires a semaphore slot (blocking if at capacity) then delegates
// to the underlying Accept. If the listener is closed while waiting for a
// slot, Accept returns the underlying listener's Close error. If the
// underlying Accept fails after acquiring a slot, the slot is immediately
// released.
func (l *limitedListener) Accept() (net.Conn, error) {
	select {
	case l.sem <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitedConn{Conn: c, sem: l.sem}, nil
}

// Close closes the underlying listener and unblocks any Accept calls that
// are waiting for a semaphore slot.
func (l *limitedListener) Close() error {
	err := l.Listener.Close()
	select {
	case <-l.done:
	default:
		close(l.done)
	}
	return err
}

// limitedConn wraps a net.Conn so that the first call to Close returns its
// semaphore slot to the pool. Subsequent Close calls delegate to the
// underlying Conn only.
type limitedConn struct {
	net.Conn
	sem         chan struct{}
	releaseOnce sync.Once
}

func (c *limitedConn) Close() error {
	c.releaseOnce.Do(func() { <-c.sem })
	return c.Conn.Close()
}
