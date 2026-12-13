package desync

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// adaptiveConn never replays HTTP, UDP, TLS application records, early_data or
// bytes following ClientHello. Once any server byte is returned replay is sealed.
type adaptiveConn struct {
	mu                                                               sync.Mutex
	readMu, writeMu                                                  sync.Mutex
	conn                                                             net.Conn
	ctx                                                              context.Context
	cancel                                                           context.CancelFunc
	replacing                                                        bool
	retryCancel                                                      context.CancelFunc
	retryTimer                                                       *time.Timer
	probeTimer                                                       *time.Timer
	transferTimer                                                    *time.Timer
	readEpoch                                                        uint64
	transferReadStarted                                              time.Time
	probeExpired                                                     bool
	pendingRetryFailure                                              bool
	stop                                                             func() bool
	adaptive                                                         *Adaptive
	keys                                                             []string
	destination                                                      M.Socksaddr
	dial                                                             tcpDial
	candidates                                                       []option.DesyncOptions
	index, attempts                                                  int
	deadline, started                                                time.Time
	readAttemptDeadline                                              time.Time
	readDeadline, writeDeadline                                      time.Time
	flight                                                           []byte
	sealed, closed, observed, probe, released                        bool
	readBytes, writeBytes                                            int64
	slowSamples                                                      int
	lastRead, lastWrite                                              time.Time
	sampledWriteBytes                                                int64
	tlsFlight, verified, terminalFailure                             bool
	tlsHeaderBytes, tlsRecordLength                                  int
	legacySent                                                       bool
	suspected, transportErrorReported                                bool
	responseBytes, pendingReadBytes                                  int64
	tlsApplicationBytes                                              int64
	tlsApplicationSent                                               bool
	tlsApplicationClaimed                                            bool
	writePending                                                     bool
	readEOF                                                          bool
	firstResponse, exchangeStarted                                   time.Time
	writeClosed, reading, writing, initialWriteDone, initialReadDone bool
}

// Buffered engines report actual sends, including asynchronous assembly flushes
// and partial sends. Without an observer, retain the call site's legacy policy.
func (c *adaptiveConn) applicationSentLocked(legacy bool) bool {
	if observer, ok := common.Cast[interface{ ApplicationDataSent() bool }](c.conn); ok {
		return observer.ApplicationDataSent()
	}
	return legacy
}

// Only counts are retained while a write is in flight. Reads may complete
// first; their evidence is committed only after a complete, successful send.
func (c *adaptiveConn) verificationThreshold() int64 {
	threshold := int64(c.adaptive.options.Adaptive.VerifyBytes)
	if threshold == 0 {
		threshold = 32768
	}
	return threshold
}

func (c *adaptiveConn) responseLimit() int64 {
	return max(14*1024, c.verificationThreshold())
}

func (c *adaptiveConn) observeResponseLocked(n int64) {
	if n <= 0 || c.abortedReadLocked(nil) {
		return
	}
	if c.writePending {
		c.pendingReadBytes += min(n, c.responseLimit()-c.pendingReadBytes)
		return
	}
	if c.exchangeStarted.IsZero() || !c.applicationSentLocked(true) {
		return
	}
	c.responseBytes += min(n, c.responseLimit()-c.responseBytes)
	c.verifyTransferLocked()
}

// Bytes returned with an aborted read still belong to the caller, but cannot
// supply learning evidence, including credit deferred until a concurrent send.
func (c *adaptiveConn) abortedReadLocked(err error) bool {
	var timeout net.Error
	return c.closed || c.ctx.Err() != nil || errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, net.ErrClosed) ||
		(errors.As(err, &timeout) && timeout.Timeout()) ||
		(!c.readDeadline.IsZero() && !time.Now().Before(c.readDeadline))
}

func (c *adaptiveConn) verifyTransferLocked() {
	// TLS 1.3 hides the inner content type. mTLS and session tickets can exceed
	// the byte threshold without an application exchange. Passive TLS stays
	// observed; only application-level/active verification can promote it.
	if !c.tlsFlight && c.tlsHeaderBytes == 0 && !c.exchangeStarted.IsZero() && !c.verified && !c.terminalFailure && !c.transportErrorReported && !c.probeExpired && !c.closed && c.ctx.Err() == nil && c.responseBytes >= c.verificationThreshold() {
		c.adaptive.observe(c.keys, strategyID(c.candidates[c.index]), "verified transfer", true, time.Since(c.started))
		c.verified = true
	}
}

// The first established TLS client above this socket owns transport feedback.
// Nested target TLS is already payload of that transport and must not report it
// again. Ownership lasts for this connection and does not reset its learning.
func (c *adaptiveConn) ClaimTLSApplicationData() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tlsApplicationClaimed {
		return false
	}
	c.tlsApplicationClaimed = true
	return true
}

// Feedback comes from the owning TLS transport after decryption. Its own
// handshake and tickets are excluded; tunneled target TLS records are payload.
// Opaque TLS traffic still cannot verify itself by byte count.
func (c *adaptiveConn) ReportTLSApplicationData(readBytes, writeBytes int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.verified || c.terminalFailure || c.transportErrorReported || c.probeExpired || c.abortedReadLocked(nil) {
		return
	}
	if writeBytes > 0 {
		c.tlsApplicationSent = true
	}
	if readBytes > 0 {
		c.tlsApplicationBytes += min(readBytes, c.verificationThreshold()-c.tlsApplicationBytes)
	}
	if c.tlsApplicationSent && c.tlsApplicationBytes >= c.verificationThreshold() {
		c.adaptive.observe(c.keys, strategyID(c.candidates[c.index]), "verified TLS application transfer", true, time.Since(c.started))
		c.verified = true
	}
}

// STARTTLS can begin after replay has been sealed by plaintext traffic. Inspect
// record prefixes at write boundaries, including prefixes split over writes.
// Retain only parser position/length, never application or handshake payload.
func (c *adaptiveConn) observeTLSWriteLocked(p []byte) {
	if c.tlsFlight {
		return
	}
	for i, b := range p {
		valid := false
		switch c.tlsHeaderBytes {
		case 0:
			valid = i == 0 && b == 22
		case 1:
			valid = b == 3
		case 2:
			valid = b <= 3
		case 3:
			c.tlsRecordLength = int(b) << 8
			valid = c.tlsRecordLength <= 18432
		case 4:
			c.tlsRecordLength += int(b)
			valid = c.tlsRecordLength > 0 && c.tlsRecordLength <= 18432
		case 5:
			c.tlsFlight = b == 1 // ClientHello, including a TLS upgrade.
			c.tlsHeaderBytes = 0
			return
		}
		if !valid {
			c.tlsHeaderBytes = 0
			return
		}
		c.tlsHeaderBytes++
	}
}

func (c *adaptiveConn) failureOutcome() observationOutcome {
	if !c.probe {
		return outcomeReducedFailure
	}
	return outcomeFailure
}

func (c *adaptiveConn) observeEarlyReadErrorLocked(err error, retrying bool) {
	now := time.Now()
	if c.observed || !c.applicationSentLocked(c.legacySent) || c.closed || c.probeExpired || c.ctx.Err() != nil ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, net.ErrClosed) ||
		(!c.readDeadline.IsZero() && !now.Before(c.readDeadline)) || (!c.writeDeadline.IsZero() && !now.Before(c.writeDeadline)) {
		return
	}
	outcome := c.failureOutcome()
	if retrying {
		outcome = outcomeRetryFailure
		c.pendingRetryFailure = true
	}
	c.adaptive.record(c.keys, strategyID(c.candidates[c.index]), "early read: "+err.Error(), outcome, time.Since(c.started))
	c.observed = true
}

func (c *adaptiveConn) markInitialFallbackLocked(err error, allowTimeout bool) {
	var timeout net.Error
	now := time.Now()
	if c.initialReadDone || c.closed || c.adaptive.options.Fallback == "" || !fallbackDialError(c.ctx, err) ||
		errors.Is(err, os.ErrClosed) || errors.Is(err, syscall.EBADF) ||
		(!c.readDeadline.IsZero() && !now.Before(c.readDeadline)) || (!c.writeDeadline.IsZero() && !now.Before(c.writeDeadline)) {
		return
	}
	if !allowTimeout && (errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout()) {
		return
	}
	// Terminal initial failures can select fallback without scoring unsent
	// recipes. A timeout needs an exhausted send budget or a failed safe retry.
	c.adaptive.markFallbackKeyForProbe(c.keys[0], c.probe)
}

func (c *adaptiveConn) watchTransferLocked() {
	if c.verified || c.suspected || c.terminalFailure || c.transportErrorReported || c.probeExpired || c.closed || c.ctx.Err() != nil || c.exchangeStarted.IsZero() || c.responseBytes < 14*1024 {
		return
	}
	c.transferReadStarted = time.Now()
	epoch := c.readEpoch
	c.transferTimer = time.AfterFunc(15*time.Second, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.observeTransferStallLocked(epoch)
	})
}

func (c *adaptiveConn) observeTransferStallLocked(epoch uint64) {
	now := time.Now()
	if !c.reading || c.writing || c.readEpoch != epoch || c.closed || c.verified || c.suspected || c.terminalFailure || c.transportErrorReported || c.probeExpired || c.ctx.Err() != nil || c.exchangeStarted.IsZero() || c.responseBytes < 14*1024 || now.Sub(c.transferReadStarted) < 15*time.Second ||
		(!c.readDeadline.IsZero() && !now.Before(c.readDeadline)) || (!c.writeDeadline.IsZero() && !now.Before(c.writeDeadline)) {
		return
	}
	// An opaque tunnel cannot distinguish an incomplete response from a short
	// completed response on a persistent connection. Request active verification
	// without counting passive silence as a failure or changing stream I/O.
	c.suspectTransferLocked("suspected transfer degradation after partial response", now.Sub(c.transferReadStarted))
}

func (c *adaptiveConn) suspectTransferLocked(reason string, latency time.Duration) {
	if c.verified || c.suspected || c.terminalFailure || c.probeExpired || c.closed || c.ctx.Err() != nil || !c.applicationSentLocked(true) {
		return
	}
	c.suspected = true
	c.adaptive.record(c.keys, strategyID(c.candidates[c.index]), reason, outcomeSuspected, latency)
}

// After server bytes, an opaque connection cannot distinguish incomplete
// delivery from a completed short response or a keepalive closed by the peer.
// A recent transport error requests active verification once, without a failure
// score or ban. Sharing this path prevents a write reset and its read-side echo
// from reporting the same broken connection twice.
func (c *adaptiveConn) reportTransportErrorLocked(err error, callerDeadline time.Time) {
	var timeout net.Error
	now := time.Now()
	if !c.applicationSentLocked(c.legacySent) || err == nil || errors.Is(err, io.EOF) || c.transportErrorReported || c.terminalFailure || c.probeExpired || c.closed || c.ctx.Err() != nil ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, net.ErrClosed) ||
		(errors.As(err, &timeout) && timeout.Timeout()) || (!callerDeadline.IsZero() && !now.Before(callerDeadline)) {
		return
	}
	c.transportErrorReported = true
	if c.initialReadDone {
		if !c.readEOF && !c.verified && now.Sub(c.lastRead) < 10*time.Second {
			c.suspectTransferLocked("unverified transport degradation: "+err.Error(), 0)
		}
		return
	}
	if !c.observed {
		c.adaptive.record(c.keys, strategyID(c.candidates[c.index]), "write: "+err.Error(), c.failureOutcome(), 0)
		c.observed = true
		c.terminalFailure = true
	}
}

func (c *adaptiveConn) releaseLocked() {
	if c.probeTimer != nil {
		c.probeTimer.Stop()
		c.probeTimer = nil
	}
	if c.probe && !c.released {
		c.adaptive.release(c.keys[0])
		c.released = true
	}
}

// A permit belongs to the bounded initial probe, not the lifetime of an idle
// TCP connection. Never penalize a strategy for a client that has not finished
// ClientHello or is not reading its response. An unanswered read after a complete
// flight may contribute one timeout, while
// subsequent errors/responses from this expired probe cannot change learning.
func (c *adaptiveConn) expireProbeLocked() {
	if c.closed || c.sealed || time.Now().Before(c.deadline) {
		return
	}
	if !c.observed && c.reading && !c.replacing && !c.writing && c.initialWriteDone && c.applicationSentLocked(c.legacySent) && ReplayableClientHello(c.flight) && c.ctx.Err() == nil &&
		(c.readDeadline.IsZero() || time.Now().Before(c.readDeadline)) &&
		(c.writeDeadline.IsZero() || time.Now().Before(c.writeDeadline)) {
		c.adaptive.record(c.keys, strategyID(c.candidates[c.index]), "initial probe budget exhausted", c.failureOutcome(), time.Since(c.started))
	}
	c.probeExpired = true
	c.observed = true
	c.sealed = true
	c.flight = nil
	c.releaseLocked()
	// Existing socket deadlines still bound an in-flight first write or TLS
	// response wait. Do not install a timeout on ordinary established traffic.
}
func (c *adaptiveConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	for {
		c.mu.Lock()
		c.expireProbeLocked()
		if c.closed {
			c.mu.Unlock()
			return 0, net.ErrClosed
		}
		conn := c.conn
		_ = conn.SetReadDeadline(c.effectiveReadDeadlineLocked())
		c.reading = true
		c.readEpoch++
		c.watchTransferLocked()
		c.mu.Unlock()
		start := time.Now()
		n, err := conn.Read(p)
		c.mu.Lock()
		if c.transferTimer != nil {
			c.transferTimer.Stop()
			c.transferTimer = nil
		}
		c.expireProbeLocked()
		c.reading = false
		aborted := c.abortedReadLocked(err)
		if aborted {
			c.pendingReadBytes = 0
		}
		if errors.Is(err, io.EOF) {
			c.readEOF = true
		}
		if n > 0 {
			c.initialReadDone = true
			c.readBytes += int64(n)
			if !c.observed && !aborted {
				c.firstResponse = time.Now()
				if c.tlsFlight && p[0] == 21 && c.applicationSentLocked(true) {
					c.adaptive.record(c.keys, strategyID(c.candidates[c.index]), "TLS alert", c.failureOutcome(), time.Since(c.started))
					c.terminalFailure = true
				} else {
					c.adaptive.record(c.keys, strategyID(c.candidates[c.index]), "server response; transfer unverified", outcomeHandshake, time.Since(c.started))
				}
			}
			// Any returned server bytes end early-read failure attribution,
			// even when cancellation makes their learning evidence neutral.
			c.observed = true
			c.lastRead = time.Now()
			if err != nil {
				c.reportTransportErrorLocked(err, c.readDeadline)
			}
			if !aborted {
				c.observeResponseLocked(int64(n))
			}
			c.sealed = true
			c.flight = nil
			c.releaseLocked()
			_ = conn.SetReadDeadline(c.readDeadline)
			if !c.writing {
				c.finishInitialWriteLocked()
			}
			elapsed := time.Since(start)
			if !aborted && elapsed > 2*time.Second && n < 1024 && c.writeBytes > c.sampledWriteBytes && time.Since(c.lastWrite) < 10*time.Second {
				c.slowSamples++
			} else {
				c.slowSamples = 0
			}
			if c.slowSamples == 3 {
				c.suspectTransferLocked("three active slow-read observations", elapsed)
			}
			c.sampledWriteBytes = c.writeBytes
			c.mu.Unlock()
			return n, err
		}
		if err == nil {
			c.mu.Unlock()
			return n, nil
		}
		if c.sealed {
			c.observeEarlyReadErrorLocked(err, false)
			if c.writeBytes > 0 || c.writePending {
				c.markInitialFallbackLocked(err, c.pendingRetryFailure)
			}
			if !errors.Is(err, io.EOF) && !c.terminalFailure && !c.probeExpired && !c.closed && c.ctx.Err() == nil && c.readBytes > 0 {
				var timeout net.Error
				if errors.As(err, &timeout) && timeout.Timeout() {
					if c.writeBytes > c.sampledWriteBytes && time.Since(c.lastWrite) < 10*time.Second {
						c.slowSamples++
					} else {
						c.slowSamples = 0
					}
					if c.slowSamples == 3 {
						c.suspectTransferLocked("three active stalled-read observations", 0)
					}
				} else {
					c.reportTransportErrorLocked(err, c.readDeadline)
				}
			}
			c.mu.Unlock()
			return n, err
		}
		c.mu.Unlock()
		// Serialize the replay decision against new application writes and close.
		c.writeMu.Lock()
		c.mu.Lock()
		c.expireProbeLocked()
		eligible := c.applicationSentLocked(c.legacySent) && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) && !c.closed && !c.sealed && ReplayableClientHello(c.flight) && c.index+1 < c.attempts && c.index+1 < len(c.candidates) && time.Now().Before(c.deadline) && c.ctx.Err() == nil && (c.readDeadline.IsZero() || time.Now().Before(c.readDeadline))
		c.observeEarlyReadErrorLocked(err, eligible)
		if !eligible {
			if c.writeBytes > 0 || c.writePending {
				c.markInitialFallbackLocked(err, c.pendingRetryFailure)
			}
			c.sealed = true
			c.flight = nil
			c.releaseLocked()
			c.mu.Unlock()
			c.writeMu.Unlock()
			return 0, err
		}
		old := c.conn
		c.replacing = true
		c.legacySent = false
		c.index++
		opts := c.candidates[c.index]
		flight := append([]byte(nil), c.flight...)
		c.mu.Unlock()
		_ = old.Close()
		trial, cancel := context.WithDeadline(c.ctx, c.deadline)
		c.mu.Lock()
		c.retryCancel = cancel
		c.updateRetryDeadlineLocked()
		c.mu.Unlock()
		replacement, dialErr := c.dial(trial, c.ctx, c.destination, opts)
		cancel()
		c.mu.Lock()
		c.expireProbeLocked()
		c.retryCancel = nil
		if c.retryTimer != nil {
			c.retryTimer.Stop()
			c.retryTimer = nil
		}
		if dialErr != nil && ((!c.readDeadline.IsZero() && !time.Now().Before(c.readDeadline)) || (!c.writeDeadline.IsZero() && !time.Now().Before(c.writeDeadline))) {
			dialErr = os.ErrDeadlineExceeded
		}
		c.replacing = false
		if c.closed {
			if replacement != nil {
				_ = replacement.Close()
			}
			c.mu.Unlock()
			c.writeMu.Unlock()
			return 0, net.ErrClosed
		}
		if dialErr == nil {
			c.conn = replacement
			c.initialWriteDone = false
			c.writing = true
			c.readAttemptDeadline = time.Time{}
			dialErr = c.updateReadDeadlineLocked()
			if dialErr == nil {
				dialErr = c.prepareFirstFlightLocked()
			}
		}
		c.observed = c.probeExpired
		c.mu.Unlock()
		if dialErr == nil {
			_, dialErr = writeAll(replacement, flight)
			c.mu.Lock()
			c.writing = false
			c.legacySent = dialErr == nil
			if !c.closed {
				c.finishInitialWriteLocked()
			}
			c.mu.Unlock()
		}
		c.writeMu.Unlock()
		if dialErr != nil {
			c.mu.Lock()
			c.expireProbeLocked()
			c.observeEarlyReadErrorLocked(dialErr, false)
			c.markInitialFallbackLocked(dialErr, c.pendingRetryFailure)
			c.observed = true
			c.sealed = true
			c.flight = nil
			c.releaseLocked()
			c.mu.Unlock()
			if replacement != nil {
				_ = replacement.Close()
			}
			return 0, dialErr
		}
	}
}
func earlierDeadline(a, b time.Time) time.Time {
	if b.IsZero() || (!a.IsZero() && a.Before(b)) {
		return a
	}
	return b
}
func writeAll(c net.Conn, p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n, err := c.Write(p)
		total += n
		p = p[n:]
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}
func (c *adaptiveConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	c.expireProbeLocked()
	if c.closed || c.writeClosed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	conn := c.conn
	afterResponse := c.initialReadDone
	var sendDeadline time.Time
	if !c.initialWriteDone {
		sendDeadline = c.deadline
	} else if _, buffered := common.Cast[firstFlightDeadlineSetter](conn); buffered && !c.applicationSentLocked(c.legacySent) {
		// Buffered acceptance can finish the outer Write before the engine's
		// first send has completed or released its own deadline.
		sendDeadline = c.deadline
	}
	c.writing = true
	if !c.initialWriteDone {
		if err := conn.SetWriteDeadline(c.effectiveWriteDeadlineLocked()); err != nil {
			c.writing = false
			c.mu.Unlock()
			return 0, err
		}
	}
	c.observeTLSWriteLocked(p)
	if !c.sealed {
		if len(c.flight)+len(p) > c.adaptive.options.Adaptive.MaxBuffer {
			c.sealed = true
			c.flight = nil
			c.releaseLocked()
		} else {
			c.flight = append(c.flight, p...)
			if !possibleClientHello(c.flight) {
				c.sealed = true
				c.flight = nil
				c.releaseLocked()
			}
		}
	}
	if !c.initialReadDone {
		// A concurrent Read may already be waiting. Arm a retry timeout only
		// for a complete safe ClientHello, or restore the latest caller deadline
		// immediately when this Write makes replay impossible.
		if err := c.updateReadDeadlineLocked(); err != nil {
			c.writing = false
			c.sealed = true
			c.flight = nil
			c.releaseLocked()
			c.mu.Unlock()
			return 0, err
		}
	}
	c.writePending = len(p) > 0
	c.pendingReadBytes = 0
	c.mu.Unlock()
	n, err := conn.Write(p)
	c.mu.Lock()
	c.expireProbeLocked()
	c.writing = false
	pending := c.pendingReadBytes
	c.pendingReadBytes = 0
	c.writePending = false
	if !c.initialWriteDone {
		c.finishInitialWriteLocked()
	}
	c.writeBytes += int64(n)
	if n > 0 && n == len(p) && err == nil && !c.closed && c.ctx.Err() == nil {
		c.legacySent = c.legacySent || c.initialWriteDone
		// This is an activity marker for neutral stall observations, not
		// evidence of an application request inside opaque TLS.
		if (!c.tlsFlight || afterResponse) && c.exchangeStarted.IsZero() {
			c.exchangeStarted = time.Now()
		}
		c.observeResponseLocked(pending)
		c.lastWrite = time.Now()
		if c.transferTimer != nil {
			c.transferTimer.Stop()
			c.transferTimer = nil
		}
		if c.reading {
			c.watchTransferLocked()
		}
	}
	if n != len(p) || err != nil {
		if len(p) > 0 {
			c.markInitialFallbackLocked(err, !sendDeadline.IsZero() && !time.Now().Before(sendDeadline))
		}
		c.sealed = true
		c.flight = nil
		c.releaseLocked()
		_ = conn.SetReadDeadline(c.effectiveReadDeadlineLocked())
		c.reportTransportErrorLocked(err, c.writeDeadline)
	}
	c.mu.Unlock()
	return n, err
}

func (c *adaptiveConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	c.expireProbeLocked()
	if c.closed {
		c.mu.Unlock()
		return net.ErrClosed
	}
	if c.writeClosed {
		c.mu.Unlock()
		return nil
	}
	// FIN ends the replayable flight. Preserve the socket and context for the
	// response; a subsequent read error must not reopen and replay after FIN.
	c.sealed = true
	c.flight = nil
	c.releaseLocked()
	_ = c.conn.SetReadDeadline(c.effectiveReadDeadlineLocked())
	c.writing = true
	conn := c.conn
	c.mu.Unlock()
	writer, _ := N.UnwrapCountWriter(conn, nil)
	closer, ok := N.UnwrapWriter(writer).(N.WriteCloser)
	var err error
	if !ok {
		err = errors.New("desync: underlying connection does not support CloseWrite")
	} else {
		err = closer.CloseWrite()
	}
	c.mu.Lock()
	c.writing = false
	if err == nil {
		c.writeClosed = true
		c.finishInitialWriteLocked()
	}
	c.mu.Unlock()
	return err
}
func (c *adaptiveConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	if c.transferTimer != nil {
		c.transferTimer.Stop()
		c.transferTimer = nil
	}
	if c.retryTimer != nil {
		c.retryTimer.Stop()
		c.retryTimer = nil
	}
	c.flight = nil
	c.releaseLocked()
	conn := c.conn
	stop := c.stop
	cancel := c.cancel
	c.mu.Unlock()
	if stop != nil {
		stop()
	}
	if cancel != nil {
		cancel()
	}
	return conn.Close()
}
func (c *adaptiveConn) LocalAddr() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn.LocalAddr()
}
func (c *adaptiveConn) RemoteAddr() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn.RemoteAddr()
}
func (c *adaptiveConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireProbeLocked()
	if c.closed {
		return net.ErrClosed
	}
	c.readDeadline = t
	c.writeDeadline = t
	if c.replacing {
		c.updateRetryDeadlineLocked()
		return nil
	}
	return errors.Join(c.conn.SetReadDeadline(c.effectiveReadDeadlineLocked()), c.conn.SetWriteDeadline(c.effectiveWriteDeadlineLocked()))
}
func (c *adaptiveConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireProbeLocked()
	if c.closed {
		return net.ErrClosed
	}
	c.readDeadline = t
	if c.replacing {
		c.updateRetryDeadlineLocked()
		return nil
	}
	return c.conn.SetReadDeadline(c.effectiveReadDeadlineLocked())
}
func (c *adaptiveConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireProbeLocked()
	if c.closed {
		return net.ErrClosed
	}
	c.writeDeadline = t
	if c.replacing {
		c.updateRetryDeadlineLocked()
		return nil
	}
	return c.conn.SetWriteDeadline(c.effectiveWriteDeadlineLocked())
}

type firstFlightDeadlineSetter interface{ SetFirstFlightDeadline(time.Time) error }

func (c *adaptiveConn) prepareFirstFlightLocked() error {
	if limiter, ok := common.Cast[firstFlightDeadlineSetter](c.conn); ok {
		if err := limiter.SetFirstFlightDeadline(c.deadline); err != nil {
			return err
		}
	}
	return c.conn.SetWriteDeadline(c.effectiveWriteDeadlineLocked())
}

func (c *adaptiveConn) effectiveWriteDeadlineLocked() time.Time {
	if !c.initialWriteDone {
		return earlierDeadline(c.writeDeadline, c.deadline)
	}
	return c.writeDeadline
}

func (c *adaptiveConn) effectiveReadDeadlineLocked() time.Time {
	if !c.initialReadDone && !c.sealed && !c.readAttemptDeadline.IsZero() {
		return earlierDeadline(c.readDeadline, earlierDeadline(c.deadline, c.readAttemptDeadline))
	}
	return c.readDeadline
}

func (c *adaptiveConn) updateReadDeadlineLocked() error {
	if !c.sealed && c.readAttemptDeadline.IsZero() && ReplayableClientHello(c.flight) {
		// Share the remaining total budget among the candidates still available.
		now := time.Now()
		c.readAttemptDeadline = now.Add(c.deadline.Sub(now) / time.Duration(c.attempts-c.index))
	}
	return c.conn.SetReadDeadline(c.effectiveReadDeadlineLocked())
}

func (c *adaptiveConn) finishInitialWriteLocked() {
	if !c.sealed && !c.initialReadDone && !ReplayableClientHello(c.flight) {
		// An assembly timeout may flush a partial ClientHello unchanged. Later
		// fragments still belong to the same bounded logical initial flight.
		_ = c.conn.SetWriteDeadline(c.effectiveWriteDeadlineLocked())
		return
	}
	wasDone := c.initialWriteDone
	c.initialWriteDone = true
	// A buffered engine owns its cap until its asynchronous flush finishes.
	// Only a server response can finish that phase earlier.
	if limiter, buffered := common.Cast[firstFlightDeadlineSetter](c.conn); buffered {
		if c.initialReadDone {
			_ = limiter.SetFirstFlightDeadline(time.Time{})
		}
	}
	if !wasDone {
		_ = c.conn.SetWriteDeadline(c.writeDeadline)
	}
}

func possibleClientHello(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	if data[0] != 22 {
		return false
	}
	for len(data) > 0 {
		if len(data) < 5 {
			return true
		}
		if data[0] != 22 || data[1] != 3 || data[2] > 3 {
			return false
		}
		n := int(binary.BigEndian.Uint16(data[3:5]))
		if n == 0 || n > 18432 {
			return false
		}
		if len(data) < 5+n {
			return true
		}
		data = data[5+n:]
	}
	return true
}

// ReplayableClientHello validates the complete record and handshake boundaries,
// variable vectors and extensions, and excludes TLS 1.3 0-RTT offers explicitly.
func ReplayableClientHello(data []byte) bool {
	if len(data) == 0 || !possibleClientHello(data) {
		return false
	}
	var hello []byte
	for len(data) > 0 {
		if len(data) < 5 {
			return false
		}
		n := int(binary.BigEndian.Uint16(data[3:5]))
		if len(data) < 5+n {
			return false
		}
		hello = append(hello, data[5:5+n]...)
		data = data[5+n:]
	}
	if len(hello) < 4 || hello[0] != 1 {
		return false
	}
	length := int(hello[1])<<16 | int(hello[2])<<8 | int(hello[3])
	if length != len(hello)-4 || length < 41 {
		return false
	}
	p := hello[4:]
	if p[0] != 3 || p[1] > 3 {
		return false
	}
	p = p[34:]
	if len(p) < 1 {
		return false
	}
	n := int(p[0])
	if n > 32 || len(p) < 1+n+2 {
		return false
	}
	p = p[1+n:]
	n = int(binary.BigEndian.Uint16(p))
	if n < 2 || n%2 != 0 || len(p) < 2+n+1 {
		return false
	}
	p = p[2+n:]
	n = int(p[0])
	if n < 1 || len(p) < 1+n {
		return false
	}
	p = p[1+n:]
	if len(p) == 0 {
		return true
	}
	if len(p) < 2 {
		return false
	}
	n = int(binary.BigEndian.Uint16(p))
	p = p[2:]
	if n != len(p) {
		return false
	}
	seen := map[uint16]bool{}
	for len(p) > 0 {
		if len(p) < 4 {
			return false
		}
		kind := binary.BigEndian.Uint16(p)
		size := int(binary.BigEndian.Uint16(p[2:]))
		if kind == 42 || seen[kind] || len(p) < 4+size {
			return false
		}
		seen[kind] = true
		p = p[4+size:]
	}
	return true
}

// Deadline changes must also interrupt a replacement dial that is currently
// standing in for Read/Write on the retired socket. The total budget is separate.
func (c *adaptiveConn) updateRetryDeadlineLocked() {
	if c.retryTimer != nil {
		c.retryTimer.Stop()
		c.retryTimer = nil
	}
	if c.retryCancel == nil {
		return
	}
	deadline := c.readDeadline
	if !c.writeDeadline.IsZero() && (deadline.IsZero() || c.writeDeadline.Before(deadline)) {
		deadline = c.writeDeadline
	}
	if !deadline.IsZero() {
		cancel := c.retryCancel
		c.retryTimer = time.AfterFunc(time.Until(deadline), cancel)
	}
}
