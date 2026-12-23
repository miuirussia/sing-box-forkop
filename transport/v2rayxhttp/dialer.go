package xhttp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/common/force_close"
	common "github.com/sagernet/sing-box/common/xray"
	"github.com/sagernet/sing-box/common/xray/buf"
	"github.com/sagernet/sing-box/common/xray/signal/done"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// interface to abstract between use of browser dialer, vs net/http
type DialerClient interface {
	IsClosed() bool
	Close()
	CloseIdleConnections()

	// ctx, url, sessionId, body, uploadOnly
	OpenStream(context.Context, string, string, io.Reader, bool) (io.ReadCloser, net.Addr, net.Addr, error)

	// ctx, url, sessionId, seqStr, payload
	PostPacket(context.Context, string, string, string, buf.MultiBuffer) error
}

// implements xhttp.DialerClient in terms of direct network connections
type DefaultDialerClient struct {
	options      *option.V2RayXHTTPBaseOptions
	client       *http.Client
	closed       bool
	failed       bool
	ctx          context.Context
	cancel       context.CancelFunc
	uploadClient *http.Client

	mtx sync.RWMutex
}

func (c *DefaultDialerClient) Close() {
	c.mtx.Lock()
	defer c.mtx.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	c.cancel()
	force_close.ResetTransport(c.client.Transport)
	if c.uploadClient != nil {
		c.uploadClient.CloseIdleConnections()
	}
}

// fail takes the client out of service after a failed request, as Xray's: the sessions on its connections
// go on, and the pool closes it once the last of them is over.
func (c *DefaultDialerClient) fail() {
	c.mtx.Lock()
	defer c.mtx.Unlock()
	c.failed = true
}

func (c *DefaultDialerClient) CloseIdleConnections() {
	c.mtx.RLock()
	defer c.mtx.RUnlock()
	c.client.CloseIdleConnections()
	if c.uploadClient != nil {
		c.uploadClient.CloseIdleConnections()
	}
}

func (c *DefaultDialerClient) IsClosed() bool {
	c.mtx.RLock()
	defer c.mtx.RUnlock()
	return c.closed || c.failed
}

func (c *DefaultDialerClient) OpenStream(ctx context.Context, url string, sessionId string, body io.Reader, uploadOnly bool) (wrc io.ReadCloser, remoteAddr, localAddr net.Addr, err error) {
	// this is done when the TCP/UDP connection to the server was established,
	// and we can unblock the Dial function and print correct net addresses in
	// logs
	gotConn := done.New()
	var connection atomic.Pointer[httptrace.GotConnInfo]
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(connInfo httptrace.GotConnInfo) {
			connection.Store(&connInfo)
			gotConn.Close()
		},
	})
	method := "GET" // stream-down
	if body != nil {
		method = c.options.GetNormalizedUplinkHTTPMethod() // stream-up/one
	}
	reqCtx, cancelRequest := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(c.ctx, cancelRequest)
	cancel := func() { stop(); cancelRequest() }
	req, err := http.NewRequestWithContext(reqCtx, method, url, body)
	if err != nil {
		cancel()
		return nil, nil, nil, err
	}
	FillStreamRequest(req, sessionId, "", c.options)
	streamReader := &WaitReadCloser{wait: done.New(), Cancel: cancel}
	wrc = streamReader
	var failure atomic.Pointer[error]
	go func() {
		resp, err := c.client.Do(req)
		if err != nil {
			failure.Store(&err)
			if !uploadOnly && !errors.Is(err, context.Canceled) { // stream-down is enough
				c.fail()
			}
			cancel()
			gotConn.Close()
			common.Close(body)
			streamReader.Close()
			return
		}
		if resp.StatusCode != 200 || uploadOnly { // stream-up
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close() // if it is called immediately, the upload will be interrupted also
			common.Close(body)
			cancel()
			streamReader.Close()
			return
		}
		streamReader.Set(resp.Body)
	}()
	// The request outlives the dial once its stream has a carrier, but waiting
	// for that carrier still belongs to the caller's cancellation budget.
	select {
	case <-gotConn.Wait():
	case <-ctx.Done():
	}
	if err = ctx.Err(); err != nil {
		streamReader.Close()
		common.Close(body)
		return nil, nil, nil, err
	}
	// a request that failed before it had a connection fails the dial; a later failure ends the stream
	if failed := failure.Load(); failed != nil {
		err = *failed
	}
	if info := connection.Load(); info != nil {
		remoteAddr = info.Conn.RemoteAddr()
		localAddr = info.Conn.LocalAddr()
	}
	return
}

func (c *DefaultDialerClient) PostPacket(ctx context.Context, url string, sessionId string, seqStr string, payload buf.MultiBuffer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(c.ctx, cancel)
	defer stop()
	if err := c.ctx.Err(); err != nil {
		buf.ReleaseMulti(payload)
		return err
	}
	method := c.options.GetNormalizedUplinkHTTPMethod()
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		buf.ReleaseMulti(payload)
		return err
	}
	FillPacketRequest(req, sessionId, seqStr, payload, c.options)
	client := c.client
	if c.uploadClient != nil {
		client = c.uploadClient
	}
	resp, err := client.Do(req)
	if err != nil {
		// A cancelled post does not retire the client's other sessions.
		if ctx.Err() == nil {
			c.fail()
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return E.New("bad status code: ", resp.Status)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	return err
}

type WaitReadCloser struct {
	wait   *done.Instance
	Cancel context.CancelFunc
	reader atomic.Pointer[io.ReadCloser]
}

func (w *WaitReadCloser) Set(rc io.ReadCloser) {
	w.reader.Store(&rc)
	if w.wait.Done() {
		if p := w.reader.Swap(nil); p != nil {
			(*p).Close()
		}
	}
	w.wait.Close()
}

func (w *WaitReadCloser) Read(b []byte) (int, error) {
	rc := w.reader.Load()
	if rc == nil {
		<-w.wait.Wait()
		if rc = w.reader.Load(); rc == nil {
			return 0, io.ErrClosedPipe
		}
	}
	return (*rc).Read(b)
}

func (w *WaitReadCloser) Close() error {
	if w.Cancel != nil {
		w.Cancel()
	}
	w.wait.Close()
	if p := w.reader.Swap(nil); p != nil {
		return (*p).Close()
	}
	return nil
}

func ApplyMetaToRequest(options *option.V2RayXHTTPBaseOptions, req *http.Request, sessionId string, seqStr string) {
	sessionPlacement := options.GetNormalizedSessionPlacement()
	seqPlacement := options.GetNormalizedSeqPlacement()
	sessionKey := options.GetNormalizedSessionKey()
	seqKey := options.GetNormalizedSeqKey()
	if sessionId != "" {
		switch sessionPlacement {
		case option.PlacementPath:
			req.URL.Path = appendToPath(req.URL.Path, sessionId)
		case option.PlacementQuery:
			q := req.URL.Query()
			q.Set(sessionKey, sessionId)
			req.URL.RawQuery = q.Encode()
		case option.PlacementHeader:
			req.Header.Set(sessionKey, sessionId)
		case option.PlacementCookie:
			req.AddCookie(&http.Cookie{Name: sessionKey, Value: sessionId})
		}
	}
	if seqStr != "" {
		switch seqPlacement {
		case option.PlacementPath:
			req.URL.Path = appendToPath(req.URL.Path, seqStr)
		case option.PlacementQuery:
			q := req.URL.Query()
			q.Set(seqKey, seqStr)
			req.URL.RawQuery = q.Encode()
		case option.PlacementHeader:
			req.Header.Set(seqKey, seqStr)
		case option.PlacementCookie:
			req.AddCookie(&http.Cookie{Name: seqKey, Value: seqStr})
		}
	}
}

func appendToPath(path, value string) string {
	if strings.HasSuffix(path, "/") {
		return path + value
	}
	return path + "/" + value
}
