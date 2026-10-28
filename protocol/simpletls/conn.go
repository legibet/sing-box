package simpletls

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
)

// streamCloseTimeout bounds how long Close waits for the peer to end its side
// of the stream before dropping the conn.
const streamCloseTimeout = 5 * time.Second

// streamConn presents one logical proxy stream as a net.Conn on top of a
// shared TLS connection. It frames every Write (splitting at maxFrameData)
// and parses incoming frames in Read.
//
// Close ends whichever directions are still open: it sends an abort if no
// terminal frame was sent yet, and drains incoming frames up to the peer's
// terminal frame. onClose then reports whether the conn is aligned for the
// next stream; it is not after an IO or protocol error, or when the peer
// does not finish within streamCloseTimeout.
type streamConn struct {
	conn net.Conn

	readMu  sync.Mutex
	readBuf []byte
	readErr error

	writeMu   sync.Mutex
	writePad  padding
	writeDone bool

	failed    atomic.Bool
	closed    atomic.Bool
	closeOnce sync.Once
	onClose   func(reusable bool)
}

func newStreamConn(conn net.Conn, onClose func(reusable bool)) *streamConn {
	return &streamConn{conn: conn, onClose: onClose}
}

func (c *streamConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	// Loop over empty data frames: a malicious peer may send frames with
	// dataLen=0, and returning (0, nil) to the caller would violate the
	// io.Reader contract.
	for len(c.readBuf) == 0 {
		if c.readErr != nil {
			return 0, c.readErr
		}
		data, err := readFrame(c.conn)
		if err != nil {
			var idle *idleTimeout
			if errors.As(err, &idle) {
				return 0, idle.err
			}
			c.endRead(err)
			return 0, c.readErr
		}
		c.readBuf = data
	}
	n := copy(p, c.readBuf)
	c.readBuf = c.readBuf[n:]
	return n, nil
}

// endRead records why the read direction stopped. Only a terminal frame
// keeps the conn aligned.
func (c *streamConn) endRead(err error) {
	var end *streamEnd
	if errors.As(err, &end) {
		c.readErr = end.err
		return
	}
	c.failed.Store(true)
	c.readErr = err
}

func (c *streamConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if c.writeDone {
		return 0, io.ErrClosedPipe
	}
	written := 0
	for len(p) > 0 {
		chunk := min(len(p), maxFrameData)
		if err := writeFrame(c.conn, &c.writePad, p[:chunk]); err != nil {
			c.failed.Store(true)
			return written, err
		}
		written += chunk
		p = p[chunk:]
	}
	return written, nil
}

// endWrite sends the write direction's terminal frame unless one was sent.
func (c *streamConn) endWrite(writeEnd func(io.Writer) error) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeDone {
		return nil
	}
	c.writeDone = true
	if err := writeEnd(c.conn); err != nil {
		c.failed.Store(true)
		return err
	}
	return nil
}

func (c *streamConn) CloseWrite() error {
	return c.endWrite(writeEOS)
}

// HandshakeFailure is invoked by the sing-box routing layer when the upstream
// dial fails; the reason reaches the client as the error from its Read.
func (c *streamConn) HandshakeFailure(err error) error {
	if err == nil {
		return nil
	}
	return c.endWrite(func(w io.Writer) error { return writeErr(w, err.Error()) })
}

func (c *streamConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		if c.failed.Load() {
			common.Close(c.conn)
			c.onClose(false)
			return
		}
		go c.finish()
	})
	return nil
}

// finish sends the abort and drains in parallel: the peer may be blocked
// writing to us and only reads again once we read. Each waits for a Read or
// Write still in flight to return first. A failure on either side closes the
// conn to unblock the other.
func (c *streamConn) finish() {
	timer := time.AfterFunc(streamCloseTimeout, func() { common.Close(c.conn) })
	written := make(chan struct{})
	go func() {
		_ = c.endWrite(func(w io.Writer) error { return writeErr(w, "") })
		if c.failed.Load() {
			common.Close(c.conn)
		}
		close(written)
	}()
	c.drain()
	if c.failed.Load() {
		common.Close(c.conn)
	}
	<-written
	reusable := timer.Stop() && !c.failed.Load() && c.conn.SetDeadline(time.Time{}) == nil
	if !reusable {
		common.Close(c.conn)
	}
	c.onClose(reusable)
}

// drain discards incoming frames until the read direction has ended.
func (c *streamConn) drain() {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	c.readBuf = nil
	if c.conn.SetReadDeadline(time.Time{}) != nil {
		c.failed.Store(true)
		return
	}
	for c.readErr == nil {
		if _, err := readFrame(c.conn); err != nil {
			c.endRead(err)
		}
	}
}

func (c *streamConn) LocalAddr() net.Addr  { return c.conn.LocalAddr() }
func (c *streamConn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }

// Deadline setters refuse once the stream is closed, since the conn may
// already carry the next stream.
func (c *streamConn) SetDeadline(t time.Time) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.conn.SetDeadline(t)
}

func (c *streamConn) SetReadDeadline(t time.Time) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.conn.SetReadDeadline(t)
}

func (c *streamConn) SetWriteDeadline(t time.Time) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.conn.SetWriteDeadline(t)
}

// NeedAdditionalReadDeadline makes sing-box keep its own read deadlines, such
// as the sniff timeout, on a wrapper: firing mid-frame would break the frame
// alignment and lose the conn.
func (c *streamConn) NeedAdditionalReadDeadline() bool { return true }

func (c *streamConn) Upstream() any { return c.conn }
