package desync

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/common/tlsspoof"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"
)

const assemblyTimeout = 250 * time.Millisecond

type fakeSendObserverKey struct{}

// WithFakeSendObserver reports each successfully emitted logical TCP fake.
// The observer may run from the first-flight assembly timer.
func WithFakeSendObserver(ctx context.Context, observer func()) context.Context {
	return context.WithValue(ctx, fakeSendObserverKey{}, observer)
}

type Conn struct {
	net.Conn
	ctx                 context.Context
	opts                option.DesyncOptions
	writeMu             sync.Mutex
	buffer              []byte
	timer               *time.Timer
	started             time.Time
	finished            bool
	writeClosed         bool
	sticky              error
	raw                 *tlsspoof.DesyncSession
	closed              chan struct{}
	once                sync.Once
	stopContext         func() bool
	stateMu             sync.Mutex
	writeDeadline       time.Time
	firstFlightDeadline time.Time
	firstFlightFinished bool
	changed             chan struct{}
	incomingTTL         int
	applicationSent     atomic.Bool
	applicationWriteMu  sync.Mutex
}

// ApplicationDataSent excludes buffered acceptance and fake-only sends. It is
// safe to query while the assembly timer or a concurrent Write is sending.
func (c *Conn) ApplicationDataSent() bool {
	return c.applicationSent.Load() || c.raw != nil && c.raw.ApplicationDataSent()
}

type applicationWriter struct{ conn *Conn }

func (w applicationWriter) Write(b []byte) (int, error) {
	if w.conn.applicationSent.Load() {
		return w.conn.Conn.Write(b)
	}
	w.conn.applicationWriteMu.Lock()
	defer w.conn.applicationWriteMu.Unlock()
	n, err := w.conn.Conn.Write(b)
	if n > 0 {
		w.conn.applicationSent.Store(true)
	}
	return n, err
}

func NewConn(ctx context.Context, conn net.Conn, o option.DesyncOptions) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := Validate(o); err != nil {
		return nil, err
	}

	if !hasNetwork(o, "tcp") {
		return conn, nil
	}
	c := &Conn{Conn: conn, ctx: ctx, opts: o, closed: make(chan struct{}), changed: make(chan struct{})}
	// Publish the repair-aware reader before any concurrent I/O or copy
	// unwrapping. The session opens its raw socket only if a raw stage runs.
	for _, profile := range o.Profiles {
		if profile.Network != "tcp" {
			continue
		}
		for _, stage := range profile.Stages {
			if rawStage(stage) {
				var err error
				c.raw, err = tlsspoof.NewDesyncSession(conn)
				if err != nil {
					return nil, err
				}
				break
			}
		}
		if c.raw != nil {
			break
		}
	}
	if needsTTL(o) {
		c.incomingTTL, _ = observedIncomingTTL(conn)
	}
	c.stopContext = context.AfterFunc(ctx, func() { c.closeUnderlying() })
	return c, nil
}
func (c *Conn) closeUnderlying() { c.once.Do(func() { close(c.closed); _ = c.Conn.Close() }) }
func (c *Conn) Close() error {
	c.closeUnderlying()
	if c.stopContext != nil {
		c.stopContext()
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.timer != nil {
		c.timer.Stop()
	}
	if c.raw != nil {
		return c.raw.Close()
	}
	return nil
}

func (c *Conn) Read(b []byte) (int, error) {
	if c.raw != nil {
		return c.raw.Read(b)
	}
	n, err := c.Conn.Read(b)
	if errors.Is(err, syscall.ECONNRESET) && !c.applicationSent.Load() {
		// The peer can receive bytes and reset while Write is still returning.
		// Publish its actual byte count before Adaptive observes the reset.
		c.applicationWriteMu.Lock()
		c.applicationWriteMu.Unlock()
	}
	return n, err
}

func (c *Conn) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := c.check(); err != nil {
		return 0, err
	}
	if c.sticky != nil {
		return 0, c.sticky
	}
	if c.writeClosed {
		return 0, net.ErrClosed
	}
	if len(b) == 0 {
		return 0, nil
	}
	if c.finished {
		return applicationWriter{c}.Write(b)
	}
	if len(c.buffer)+len(b) > maxFlight {
		err := c.flush(false)
		if err != nil {
			return 0, err
		}
		return applicationWriter{c}.Write(b)
	}
	if c.started.IsZero() {
		c.started = time.Now()
		wait := assemblyTimeout
		if deadline := c.effectiveWriteDeadline(); !deadline.IsZero() {
			wait = min(wait, max(0, time.Until(deadline)))
		}
		c.timer = time.AfterFunc(wait, func() {
			c.writeMu.Lock()
			defer c.writeMu.Unlock()
			if !c.finished {
				c.sticky = c.flush(false)
				if c.sticky != nil {
					c.closeUnderlying()
				}
			}
		})
	}
	c.buffer = append(c.buffer, b...)
	complete, err := true, error(nil)
	if c.buffer[0] != 22 || initialTLSRecord(c.buffer) {
		complete, err = flightComplete(c.buffer)
	}
	if err != nil {
		c.sticky = err
		c.closeUnderlying()
		return 0, err
	}
	if !complete {
		return len(b), nil
	}
	if c.timer != nil {
		c.timer.Stop()
	}
	// Bytes accepted by preceding calls are never replayed on a replacement
	// socket. A partial send is terminal; report conservatively for this call.
	if err = c.flush(true); err != nil {
		c.sticky = err
		c.closeUnderlying()
		return 0, err
	}
	return len(b), nil
}
func (c *Conn) flush(transform bool) (err error) {
	if c.finished {
		return c.sticky
	}
	c.finished = true
	defer func() {
		err = errors.Join(err, c.finishFirstFlight())
		c.sticky = err
	}()
	b := c.buffer
	c.buffer = nil
	if c.raw != nil {
		defer func() { err = errors.Join(err, c.raw.Close()) }()
	}
	if len(b) == 0 {
		return nil
	}
	if !transform {
		if err := c.check(); err != nil {
			return err
		}
		return writeAll(applicationWriter{c}, b)
	}
	profile := selectProfile(c.opts, "tcp", c.Conn.RemoteAddr(), payloadType(b))
	if profile == nil {
		return writeAll(applicationWriter{c}, b)
	}
	stages := matchingStages(profile.Stages, payloadType(b))
	// Record layout is a preprocessing step; validation requires it before sends.
	if len(stages) > 0 && stages[0].Kind == "tlsrec" {
		cuts := chainCuts(b, stages[0].Pos)
		if initialTLSRecord(b) && len(cuts) > 0 {
			b, err = recordSplit(b, cuts)
			if err != nil {
				return err
			}
		}
		stages = stages[1:]
	}
	if len(stages) == 0 {
		return writeAll(applicationWriter{c}, b)
	}
	if len(stages) == 1 && (stages[0].Kind == "oob" || stages[0].Kind == "disoob") {
		return c.flushOOB(b, stages[0])
	}
	if len(stages) == 1 && stages[0].Kind == "split" {
		start := 0
		for _, end := range append(chainCuts(b, stages[0].Pos), len(b)) {
			if err = c.check(); err != nil {
				return err
			}
			if err = writeAll(applicationWriter{c}, b[start:end]); err != nil {
				return err
			}
			start = end
			if end < len(b) {
				if err = c.pause(time.Duration(stages[0].Delay)); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return c.flushStages(b, stages)
}

func initialTLSRecord(b []byte) bool {
	return len(b) > 0 && b[0] == 22 && (len(b) < 2 || b[1] == 3) && (len(b) < 3 || b[2] <= 3)
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if n < 0 || n > len(b) {
			return fmt.Errorf("desync: invalid write count")
		}
		b = b[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
func (c *Conn) check() error {
	if err := c.ctx.Err(); err != nil {
		return err
	}
	select {
	case <-c.closed:
		return net.ErrClosed
	default:
	}
	deadline := c.effectiveWriteDeadline()
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return os.ErrDeadlineExceeded
	}
	return nil
}
func (c *Conn) pause(d time.Duration) error {
	if d <= 0 {
		return c.check()
	}
	end := time.Now().Add(d)
	for {
		if err := c.check(); err != nil {
			return err
		}
		c.stateMu.Lock()
		deadline, changed := minimumDeadline(c.writeDeadline, c.firstFlightDeadline), c.changed
		c.stateMu.Unlock()
		wait := time.Until(end)
		if wait <= 0 {
			return nil
		}
		if !deadline.IsZero() {
			wait = min(wait, time.Until(deadline))
		}
		timer := time.NewTimer(max(wait, 0))
		select {
		case <-timer.C:
		case <-c.ctx.Done():
		case <-c.closed:
		case <-changed:
		}
		timer.Stop()
	}
}
func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if err := c.Conn.SetWriteDeadline(minimumDeadline(t, c.firstFlightDeadline)); err != nil {
		return err
	}
	c.writeDeadline = t
	close(c.changed)
	c.changed = make(chan struct{})
	return nil
}
func (c *Conn) SetDeadline(t time.Time) error {
	if err := c.Conn.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

// SetFirstFlightDeadline bounds buffered assembly and initial segmentation
// independently of the caller's deadlines. Completion restores the caller's
// latest write deadline, including an explicitly cleared one.
func (c *Conn) SetFirstFlightDeadline(t time.Time) error {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	if c.firstFlightFinished {
		return nil
	}
	c.firstFlightDeadline = t
	close(c.changed)
	c.changed = make(chan struct{})
	return c.Conn.SetWriteDeadline(minimumDeadline(c.writeDeadline, t))
}

func (c *Conn) effectiveWriteDeadline() time.Time {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return minimumDeadline(c.writeDeadline, c.firstFlightDeadline)
}

func minimumDeadline(a, b time.Time) time.Time {
	if b.IsZero() || (!a.IsZero() && a.Before(b)) {
		return a
	}
	return b
}

func (c *Conn) finishFirstFlight() error {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	c.firstFlightFinished = true
	c.firstFlightDeadline = time.Time{}
	return c.Conn.SetWriteDeadline(c.writeDeadline)
}

func (c *Conn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeClosed {
		return nil
	}
	if err := c.check(); err != nil {
		return err
	}
	if err := c.flush(false); err != nil {
		c.sticky = err
		c.closeUnderlying()
		return err
	}
	writer, _ := N.UnwrapCountWriter(c.Conn, nil)
	if w, ok := N.UnwrapWriter(writer).(N.WriteCloser); ok {
		if err := w.CloseWrite(); err != nil {
			return err
		}
		c.writeClosed = true
		return nil
	}
	return errors.New("desync: underlying connection does not support CloseWrite")
}
func (c *Conn) Upstream() any { return c.Conn }
func (c *Conn) ReaderReplaceable() bool {
	if c.raw == nil {
		return true
	}
	if !c.writeMu.TryLock() {
		return false
	}
	defer c.writeMu.Unlock()
	return c.finished && c.sticky == nil
}
func (c *Conn) WriterReplaceable() bool {
	// finished is set before flushing. Wait until all sends, raw cleanup and
	// deadline restoration have succeeded before handing the socket to splice.
	if !c.writeMu.TryLock() {
		return false
	}
	defer c.writeMu.Unlock()
	return c.finished && c.sticky == nil && !c.writeClosed && c.check() == nil
}

// Let an already-running sing copy recheck and unwrap after the first flight,
// including a timer flush. Adaptive remains outside this wrapper and owns I/O.
func (c *Conn) NeedHandshakeForWrite() bool { return !c.WriterReplaceable() }
func (c *Conn) NeedHandshakeForRead() bool  { return !c.ReaderReplaceable() }

// ObservedRouteHops estimates distance from the reverse-path SYN-ACK TTL.
// This is an estimate, since forward and reverse paths may differ.
func (c *Conn) ObservedRouteHops() (int, bool) {
	incoming := c.incomingTTL
	initial := 0
	switch {
	case incoming > 223:
		initial = 255
	case incoming > 96 && incoming <= 128:
		initial = 128
	case incoming > 32 && incoming <= 64:
		initial = 64
	default:
		return 0, false
	}
	return initial - incoming, true
}
