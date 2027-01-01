package provider_test

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	boxProvider "github.com/sagernet/sing-box/adapter/provider"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

// Like a tunnel, this outbound uses its detour as soon as Start is called.
type startupProbe struct {
	outbound.Adapter
	adapter.Outbound
	manager adapter.OutboundManager
	detour  string
	starts  int
}

func (p *startupProbe) Type() string           { return p.Adapter.Type() }
func (p *startupProbe) Tag() string            { return p.Adapter.Tag() }
func (p *startupProbe) Network() []string      { return p.Adapter.Network() }
func (p *startupProbe) Dependencies() []string { return p.Adapter.Dependencies() }
func (p *startupProbe) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	p.starts++
	group, _ := p.manager.Outbound(p.detour)
	if group.(adapter.OutboundGroup).Selected("tcp") == nil {
		return fmt.Errorf("missing supported outbound at tunnel start")
	}
	return nil
}

func startupInstance(t *testing.T, config string) (*box.Box, context.Context) {
	t.Helper()
	ctx := include.Context(context.Background())
	registry := service.FromContext[adapter.OutboundRegistry](ctx).(*outbound.Registry)
	outbound.Register[option.DialerOptions](registry, "startup-probe", func(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options option.DialerOptions) (adapter.Outbound, error) {
		return &startupProbe{Adapter: outbound.NewAdapterWithDialerOptions("startup-probe", tag, []string{"tcp", "udp"}, options), manager: service.FromContext[adapter.OutboundManager](ctx), detour: options.Detour.Tag}, nil
	})
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(config))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
	return instance, ctx
}

func TestSubscriptionLoadedBeforeDependentTunnelStarts(t *testing.T) {
	for _, group := range []string{
		`{"type":"selector","tag":"proxy","providers":["sub"]}`,
		`{"type":"urltest","tag":"proxy","providers":["sub"]}`,
		`{"type":"fallback","tag":"proxy","providers":["sub"]}`,
		`{"type":"selector","tag":"proxy","use_all_providers":true}`,
	} {
		t.Run(group, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				fmt.Fprint(w, `{"outbounds":[{"type":"http","tag":"node","server":"127.0.0.1","server_port":8080}]}`)
			}))
			defer server.Close()
			source := server.URL
			// Exercise the encrypted source used by the router as well as plain HTTP.
			if strings.Contains(group, `"urltest"`) {
				source = incyStartupURL(t, source)
			}
			config := `{
				"log":{"disabled":true},
				"providers":[{"type":"remote","tag":"sub","url":` + strconv.Quote(source) + `}],
				"outbounds":[
					{"type":"direct","tag":"direct"},` + group + `,
					{"type":"startup-probe","tag":"tunnel","detour":"proxy"}
				]
			}`
			instance, _ := startupInstance(t, config)
			if err := instance.Start(); err != nil {
				t.Fatal(err)
			}
			if requests.Load() != 1 {
				t.Fatalf("initial requests = %d, want 1", requests.Load())
			}
		})
	}
}

func writeStartupSubscription(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		t.Error(err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	fmt.Fprintf(w, `{"outbounds":[{"type":"http","tag":"node","server":%q,"server_port":%s}]}`, host, port)
}

func serveStartupProxy(w http.ResponseWriter) {
	conn, stream, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprint(stream, "HTTP/1.1 200 Connection Established\r\n\r\n")
	if err := stream.Flush(); err != nil {
		return
	}
	if _, err := http.ReadRequest(stream.Reader); err != nil {
		return
	}
	body := strings.Repeat("x", 32768)
	fmt.Fprintf(stream, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	stream.Flush()
}

func TestColdStartWithUnavailableSubscription(t *testing.T) {
	for _, groupType := range []string{"selector", "urltest", "speedtest", "fallback"} {
		for _, cacheEnabled := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/cache=%v", groupType, cacheEnabled), func(t *testing.T) {
				var failedRequests atomic.Int32
				unavailable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					failedRequests.Add(1)
					w.WriteHeader(http.StatusServiceUnavailable)
				}))
				t.Cleanup(unavailable.Close)
				available := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/sub" {
						writeStartupSubscription(t, w, r)
						return
					}
					if r.Method == http.MethodConnect {
						serveStartupProxy(w)
						return
					}
					io.WriteString(w, strings.Repeat("x", 32768))
				}))
				t.Cleanup(available.Close)
				cache := ""
				if cacheEnabled {
					cache = `"experimental":{"cache_file":{"enabled":true,"store_subscriptions":true,"path":` + strconv.Quote(filepath.Join(t.TempDir(), "cache.db")) + `}},`
				}
				group := `{"type":` + strconv.Quote(groupType) + `,"tag":"proxy","providers":["unavailable","available"]`
				if groupType != "selector" {
					group += `,"url":` + strconv.Quote(available.URL+"/download")
				}
				group += `}`
				tunnel := ""
				if groupType != "speedtest" {
					tunnel = `,{"type":"startup-probe","tag":"tunnel","detour":"proxy"}`
				}
				instance, ctx := startupInstance(t, `{
					"log":{"disabled":true},`+cache+`
					"providers":[
						{"type":"remote","tag":"unavailable","url":`+strconv.Quote(unavailable.URL)+`,"download_detour":"direct"},
						{"type":"remote","tag":"available","url":`+strconv.Quote(available.URL+"/sub")+`,"download_detour":"direct"}
					],
					"outbounds":[{"type":"direct","tag":"direct"},`+group+tunnel+`]
				}`)
				if err := instance.Start(); err != nil {
					t.Fatalf("an unavailable subscription prevented cold startup: %v", err)
				}
				manager := service.FromContext[adapter.OutboundManager](ctx)
				proxy, _ := manager.Outbound("proxy")
				if members := proxy.(adapter.OutboundGroup).All(); len(members) != 1 || members[0] != "available/node" {
					t.Fatalf("healthy subscription members were not loaded: %v", members)
				}
				dialCtx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				conn, err := proxy.DialContext(dialCtx, "tcp", M.ParseSocksaddr(strings.TrimPrefix(available.URL, "http://")))
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(3 * time.Second))
				fmt.Fprint(conn, "GET /download HTTP/1.1\r\nHost: local.test\r\nConnection: close\r\n\r\n")
				response, err := http.ReadResponse(bufio.NewReader(conn), nil)
				if err != nil {
					t.Fatal(err)
				}
				defer response.Body.Close()
				body, err := io.ReadAll(response.Body)
				if err != nil || len(body) != 32768 {
					t.Fatalf("traffic through the healthy subscription failed: bytes=%d error=%v", len(body), err)
				}
				if failedRequests.Load() != 1 {
					t.Fatalf("initial download was retried without backoff: requests=%d", failedRequests.Load())
				}
			})
		}
	}
}

func TestInitialSubscriptionRejectsInvalidOverridePatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeStartupSubscription(t, w, r)
	}))
	t.Cleanup(server.Close)
	for _, patch := range []string{`{"server_port":"invalid"}`, `{"tls":{"enabled":"invalid"}}`} {
		t.Run(patch, func(t *testing.T) {
			instance, _ := startupInstance(t, `{
				"log":{"disabled":true},
				"providers":[{"type":"remote","tag":"sub","url":`+strconv.Quote(server.URL)+`,"override":{"patch":`+patch+`}}],
				"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"proxy","providers":["sub"]}]
			}`)
			if err := instance.Start(); err == nil || !strings.Contains(err.Error(), "override outbound node") || !strings.Contains(err.Error(), "decode patched outbound") {
				t.Fatalf("expected the local override configuration error, got %v", err)
			}
		})
	}
}

func TestInitialSubscriptionRejectsRuntimeInvalidOverridePatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeStartupSubscription(t, w, r)
	}))
	t.Cleanup(server.Close)
	for _, patch := range []string{
		`{"tls":{"enabled":true,"engine":"typo"}}`,
		`{"tls":{"enabled":true,"insecure":true,"min_version":"typo"}}`,
	} {
		t.Run(patch, func(t *testing.T) {
			instance, _ := startupInstance(t, `{
				"log":{"disabled":true},
				"providers":[{"type":"remote","tag":"sub","url":`+strconv.Quote(server.URL)+`,"override":{"patch":`+patch+`}}],
				"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"proxy","providers":["sub"]}]
			}`)
			if err := instance.Start(); err == nil || !strings.Contains(err.Error(), "invalid provider override") || !strings.Contains(err.Error(), "typo") {
				t.Fatalf("expected the runtime local override configuration error, got %v", err)
			}
		})
	}
}

func TestInitialSubscriptionFailureWithValidOverrideRemainsRecoverable(t *testing.T) {
	for _, failure := range []struct {
		name   string
		status int
		body   string
	}{
		{"runtime invalid member", http.StatusOK, `{"outbounds":[{"type":"http","tag":"node","server":"127.0.0.1","server_port":8080,"tls":{"enabled":true,"engine":"typo"}}]}`},
		{"malformed content", http.StatusOK, `{"outbounds":`},
		{"unavailable server", http.StatusServiceUnavailable, ""},
	} {
		t.Run(failure.name, func(t *testing.T) {
			var recovered atomic.Bool
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if recovered.Load() {
					writeStartupSubscription(t, w, r)
					return
				}
				w.WriteHeader(failure.status)
				fmt.Fprint(w, failure.body)
			}))
			t.Cleanup(server.Close)
			instance, ctx := startupInstance(t, `{
		"log":{"disabled":true},
		"providers":[{"type":"remote","tag":"sub","url":`+strconv.Quote(server.URL)+`,"override":{"patch":{"tls":{"insecure":true}}}}],
		"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"proxy","providers":["sub"]}]
	}`)
			if err := instance.Start(); err != nil {
				t.Fatalf("remote failure with a valid override prevented startup: %v", err)
			}
			provider, _ := service.FromContext[adapter.ProviderManager](ctx).Get("sub")
			if !provider.UpdatedAt().IsZero() || len(provider.Outbounds()) != 0 {
				t.Fatal("invalid remote member was published")
			}
			recovered.Store(true)
			if err := provider.(adapter.ProviderUpdater).Update(); err != nil {
				t.Fatal(err)
			}
			proxy, _ := service.FromContext[adapter.OutboundManager](ctx).Outbound("proxy")
			if members := proxy.(adapter.OutboundGroup).All(); len(members) != 1 || members[0] != "sub/node" {
				t.Fatalf("recovered remote member was not published: %v", members)
			}
		})
	}
}

func TestInitialSubscriptionDialerOverrideConstructionErrors(t *testing.T) {
	for _, patch := range []string{`{}`, `{"tls":{"insecure":true}}`} {
		for _, invalidLocal := range []bool{false, true} {
			t.Run(fmt.Sprintf("patch=%s/invalidLocal=%v", patch, invalidLocal), func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					tls := ""
					if !invalidLocal {
						tls = `,"tls":{"enabled":true,"engine":"typo"}`
					}
					fmt.Fprint(w, `{"outbounds":[{"type":"http","tag":"node","server":"node.example","server_port":8080`+tls+`}]}`)
				}))
				t.Cleanup(server.Close)
				resolver := "known"
				if invalidLocal {
					resolver = "missing"
				}
				instance, ctx := startupInstance(t, `{
					"log":{"disabled":true},
					"dns":{"servers":[{"type":"hosts","tag":"known","predefined":{}}]},
					"providers":[{"type":"remote","tag":"sub","url":`+strconv.Quote(server.URL)+`,"override_dialer_options":{"domain_resolver":`+strconv.Quote(resolver)+`},"override":{"patch":`+patch+`}}],
					"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"proxy","providers":["sub"]}]
				}`)
				err := instance.Start()
				if invalidLocal {
					if !errors.Is(err, boxProvider.ErrInvalidOverride) || !strings.Contains(err.Error(), "domain resolver not found: missing") {
						t.Fatalf("expected the local dialer override configuration error, got %v", err)
					}
				} else {
					if err != nil {
						t.Fatalf("invalid remote member with a valid dialer override prevented startup: %v", err)
					}
					provider, _ := service.FromContext[adapter.ProviderManager](ctx).Get("sub")
					if !provider.UpdatedAt().IsZero() || len(provider.Outbounds()) != 0 {
						t.Fatal("invalid remote member was published")
					}
				}
			})
		}
	}
}

func TestInitialSubscriptionBadContentRemainsRecoverable(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"outbounds":`)
	}))
	t.Cleanup(server.Close)
	instance, ctx := startupInstance(t, `{
		"log":{"disabled":true},
		"providers":[{"type":"remote","tag":"sub","url":`+strconv.Quote(server.URL)+`}],
		"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"proxy","providers":["sub"]}]
	}`)
	if err := instance.Start(); err != nil {
		t.Fatalf("invalid remote content prevented startup: %v", err)
	}
	provider, _ := service.FromContext[adapter.ProviderManager](ctx).Get("sub")
	if !provider.UpdatedAt().IsZero() || len(provider.Outbounds()) != 0 {
		t.Fatal("invalid remote content was published as a successful update")
	}
}

func TestUnavailableSubscriptionRecoversAfterStartup(t *testing.T) {
	var available atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !available.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.Method == http.MethodConnect {
			serveStartupProxy(w)
			return
		}
		writeStartupSubscription(t, w, r)
	}))
	t.Cleanup(server.Close)
	instance, ctx := startupInstance(t, `{
		"log":{"disabled":true},
		"providers":[{"type":"remote","tag":"sub","url":`+strconv.Quote(server.URL)+`,"download_detour":"direct"}],
		"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"proxy","providers":["sub"]}]
	}`)
	if err := instance.Start(); err != nil {
		t.Fatalf("initial download failure prevented the control API from starting: %v", err)
	}
	proxy, _ := service.FromContext[adapter.OutboundManager](ctx).Outbound("proxy")
	if _, err := proxy.DialContext(t.Context(), "tcp", M.ParseSocksaddr(strings.TrimPrefix(server.URL, "http://"))); err == nil {
		t.Fatal("an empty provider group allowed traffic")
	}
	provider, _ := service.FromContext[adapter.ProviderManager](ctx).Get("sub")
	if !provider.UpdatedAt().IsZero() {
		t.Fatal("failed initial fetch was marked successful")
	}
	available.Store(true)
	if err := provider.(adapter.ProviderUpdater).Update(); err != nil {
		t.Fatal(err)
	}
	if members := proxy.(adapter.OutboundGroup).All(); len(members) != 1 || members[0] != "sub/node" {
		t.Fatalf("recovered subscription was not published: %v", members)
	}
	conn, err := proxy.DialContext(t.Context(), "tcp", M.ParseSocksaddr(strings.TrimPrefix(server.URL, "http://")))
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func incyStartupURL(t *testing.T, target string) string {
	t.Helper()
	key, err := base64.StdEncoding.DecodeString("9tQOoMioiZ18aC0Jug1BZd/is91F5rs+JcsjPPAMJGI=")
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	payload := `{"v":1,"url":` + strconv.Quote(target) + `}`
	return "incy://crypt1/" + base64.RawURLEncoding.EncodeToString(aead.Seal(nonce, nonce, []byte(payload), nil))
}

func TestSubscriptionDownloadsThroughAnotherProviderBeforeTunnelStarts(t *testing.T) {
	var proxied atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "subscription.invalid:80" {
			t.Errorf("unexpected proxy request: %s", r.URL)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		conn, stream, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		fmt.Fprint(stream, "HTTP/1.1 200 Connection Established\r\n\r\n")
		stream.Flush()
		if _, err := http.ReadRequest(stream.Reader); err != nil {
			t.Error(err)
			return
		}
		proxied.Add(1)
		body := `{"outbounds":[{"type":"http","tag":"node","server":"127.0.0.1","server_port":8080}]}`
		fmt.Fprintf(stream, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		stream.Flush()
	}))
	defer proxy.Close()
	address, _ := url.Parse(proxy.URL)
	host, port, _ := net.SplitHostPort(address.Host)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"outbounds":[{"type":"http","tag":"relay","server":%q,"server_port":%s}]}`, host, port)
	}))
	defer server.Close()
	instance, _ := startupInstance(t, `{
		"log":{"disabled":true},
		"providers":[
			{"type":"remote","tag":"second","url":"http://subscription.invalid/sub","download_detour":"relay"},
			{"type":"remote","tag":"first","url":`+strconv.Quote(server.URL)+`}
		],
		"outbounds":[
			{"type":"direct","tag":"direct"},
			{"type":"startup-probe","tag":"tunnel","detour":"proxy"},
			{"type":"selector","tag":"proxy","providers":["second"]},
			{"type":"selector","tag":"relay","providers":["first"]}
		]
	}`)
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	if proxied.Load() != 1 {
		t.Fatalf("proxied subscription requests = %d, want 1", proxied.Load())
	}
}

func TestSharedSubscriptionMemberStartsOnce(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"outbounds":[{"type":"startup-probe","tag":"node","detour":"bootstrap"}]}`)
	}))
	config := `{
		"log":{"disabled":true},
		"experimental":{"cache_file":{"enabled":true,"store_subscriptions":true,"path":` + strconv.Quote(filepath.Join(t.TempDir(), "cache.db")) + `}},
		"providers":[{"type":"remote","tag":"sub","url":` + strconv.Quote(server.URL) + `}],
		"outbounds":[
			{"type":"direct","tag":"direct"},
			{"type":"selector","tag":"bootstrap","outbounds":["direct"]},
			{"type":"selector","tag":"first","providers":["sub"]},
			{"type":"selector","tag":"second","providers":["sub"]}
		]
	}`
	check := func(t *testing.T) {
		instance, ctx := startupInstance(t, config)
		if err := instance.Start(); err != nil {
			t.Fatal(err)
		}
		manager := service.FromContext[adapter.OutboundManager](ctx)
		for _, tag := range []string{"first", "second"} {
			group, _ := manager.Outbound(tag)
			if members := group.(adapter.OutboundGroup).All(); len(members) != 1 || members[0] != "sub/node" {
				t.Fatalf("%s members = %v", tag, members)
			}
		}
		member, _ := manager.Outbound("sub/node")
		if starts := member.(*startupProbe).starts; starts != 1 {
			t.Fatalf("subscription member started %d times, want 1", starts)
		}
	}
	t.Run("cold", check)
	server.Close()
	t.Run("cached", check)
}

func TestCachedSubscriptionStartsWithoutNetwork(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		fmt.Fprint(w, `{"outbounds":[{"type":"http","tag":"node","server":"127.0.0.1","server_port":8080}]}`)
	}))
	defer server.Close()
	config := `{
		"log":{"disabled":true},
		"experimental":{"cache_file":{"enabled":true,"store_subscriptions":true,"path":` + strconv.Quote(filepath.Join(t.TempDir(), "cache.db")) + `}},
		"providers":[{"type":"remote","tag":"sub","url":` + strconv.Quote(server.URL) + `}],
		"outbounds":[
			{"type":"direct","tag":"direct"},
			{"type":"selector","tag":"proxy","providers":["sub"]},
			{"type":"startup-probe","tag":"tunnel","detour":"proxy"}
		]
	}`
	first, _ := startupInstance(t, config)
	if err := first.Start(); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	server.Close()
	second, _ := startupInstance(t, config)
	if err := second.Start(); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 1 {
		t.Fatalf("requests = %d, want only the first download", requests.Load())
	}
}

func TestCachedSubscriptionRejectsNewInvalidOverrideWhileOffline(t *testing.T) {
	for _, patch := range []string{
		`{"server_port":"invalid"}`,
		`{"tls":{"enabled":true,"engine":"typo"}}`,
	} {
		t.Run(patch, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeStartupSubscription(t, w, r)
			}))
			t.Cleanup(server.Close)
			config := `{
				"log":{"disabled":true},
				"experimental":{"cache_file":{"enabled":true,"store_subscriptions":true,"path":` + strconv.Quote(filepath.Join(t.TempDir(), "cache.db")) + `}},
				"providers":[{"type":"remote","tag":"sub","url":` + strconv.Quote(server.URL) + `,"override":{"patch":{}}}],
				"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"proxy","providers":["sub"]}]
			}`
			first, ctx := startupInstance(t, config)
			if err := first.Start(); err != nil {
				t.Fatal(err)
			}
			if saved := service.FromContext[adapter.CacheFile](ctx).LoadSubscription("sub"); saved == nil || saved.LastUpdated.IsZero() {
				t.Fatal("valid subscription cache was not primed")
			}
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}
			server.Close()
			second, _ := startupInstance(t, strings.Replace(config, `"patch":{}`, `"patch":`+patch, 1))
			if err := second.Start(); !errors.Is(err, boxProvider.ErrInvalidOverride) || !strings.Contains(err.Error(), "restore cached outbound provider") {
				t.Fatalf("expected the cached local override error while offline, got %v", err)
			}
		})
	}
}

func TestUnusableCachedSubscriptionRemainsRecoverable(t *testing.T) {
	for _, cacheFailure := range []string{"corrupt content", "incompatible metadata", "runtime invalid member"} {
		t.Run(cacheFailure, func(t *testing.T) {
			var unavailable atomic.Bool
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if unavailable.Load() {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				writeStartupSubscription(t, w, r)
			}))
			t.Cleanup(server.Close)
			config := `{
				"log":{"disabled":true},
				"experimental":{"cache_file":{"enabled":true,"store_subscriptions":true,"path":` + strconv.Quote(filepath.Join(t.TempDir(), "cache.db")) + `}},
				"providers":[{"type":"remote","tag":"sub","url":` + strconv.Quote(server.URL) + `,"override":{"patch":{"tls":{"insecure":true}}}}],
				"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"proxy","providers":["sub"]}]
			}`
			first, ctx := startupInstance(t, config)
			if err := first.Start(); err != nil {
				t.Fatal(err)
			}
			cache := service.FromContext[adapter.CacheFile](ctx)
			saved := cache.LoadSubscription("sub")
			if saved == nil {
				t.Fatal("subscription cache was not primed")
			}
			header, _, _ := strings.Cut(string(saved.Content), "\n")
			switch cacheFailure {
			case "corrupt content":
				saved.Content = []byte(header + "\n" + `{"outbounds":`)
			case "incompatible metadata":
				saved.Content = []byte("# sing-box-provider-metadata:" + base64.RawURLEncoding.EncodeToString([]byte(`{"version":255}`)) + "\n")
			case "runtime invalid member":
				saved.Content = []byte(header + "\n" + `{"outbounds":[{"type":"http","tag":"node","server":"127.0.0.1","server_port":8080,"tls":{"enabled":true,"engine":"typo"}}]}`)
			}
			if err := cache.SaveSubscription("sub", saved); err != nil {
				t.Fatal(err)
			}
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}
			unavailable.Store(true)
			second, ctx := startupInstance(t, config)
			if err := second.Start(); err != nil {
				t.Fatalf("unusable cache prevented refetch: %v", err)
			}
			provider, _ := service.FromContext[adapter.ProviderManager](ctx).Get("sub")
			if requests.Load() != 2 || !provider.UpdatedAt().IsZero() || len(provider.Outbounds()) != 0 {
				t.Fatal("unusable cache did not trigger a fresh download without publishing members")
			}
			unavailable.Store(false)
			if err := provider.(adapter.ProviderUpdater).Update(); err != nil {
				t.Fatal(err)
			}
			proxy, _ := service.FromContext[adapter.OutboundManager](ctx).Outbound("proxy")
			if members := proxy.(adapter.OutboundGroup).All(); len(members) != 1 || members[0] != "sub/node" || provider.UpdatedAt().IsZero() {
				t.Fatalf("subscription did not recover after an unusable cache: %v", members)
			}
		})
	}
}

func TestSubscriptionDownloadCycleIsReported(t *testing.T) {
	instance, _ := startupInstance(t, `{
		"log":{"disabled":true},
		"providers":[{"type":"remote","tag":"sub","url":"http://subscription.invalid/sub","download_detour":"proxy"}],
		"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"proxy","providers":["sub"]}]
	}`)
	if err := instance.Start(); err == nil || !strings.Contains(err.Error(), "circular outbound/provider dependency") {
		t.Fatalf("expected a dependency cycle, got %v", err)
	}
}

func TestInitialSubscriptionFailureDoesNotStartAnEmptyTunnel(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer server.Close()
	instance, _ := startupInstance(t, `{
		"log":{"disabled":true},
		"providers":[{"type":"remote","tag":"sub","url":`+strconv.Quote(server.URL)+`}],
		"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"proxy","providers":["sub"]},{"type":"startup-probe","tag":"tunnel","detour":"proxy"}]
	}`)
	if err := instance.Start(); err == nil || !strings.Contains(err.Error(), "missing supported outbound at tunnel start") {
		t.Fatalf("expected the empty tunnel to refuse startup, got %v", err)
	}
}

func TestSubscriptionDownloadsThroughGroupWithStaticBootstrap(t *testing.T) {
	for _, groupType := range []string{"selector", "urltest", "fallback"} {
		t.Run(groupType, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/health" {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				requests.Add(1)
				fmt.Fprint(w, `{"outbounds":[{"type":"http","tag":"node","server":"127.0.0.1","server_port":8080}]}`)
			}))
			defer server.Close()
			group := `{"type":` + strconv.Quote(groupType) + `,"tag":"proxy","outbounds":["direct"],"providers":["sub"]`
			if groupType != "selector" {
				group += `,"url":` + strconv.Quote(server.URL+"/health")
			}
			group += `}`
			instance, ctx := startupInstance(t, `{
				"log":{"disabled":true},
				"route":{"final":"proxy"},
				"providers":[{"type":"remote","tag":"sub","url":`+strconv.Quote(server.URL)+`}],
				"outbounds":[{"type":"direct","tag":"direct"},`+group+`,{"type":"startup-probe","tag":"tunnel","detour":"proxy"}]
			}`)
			if err := instance.Start(); err != nil {
				t.Fatal(err)
			}
			outbound, _ := service.FromContext[adapter.OutboundManager](ctx).Outbound("proxy")
			if members := outbound.(adapter.OutboundGroup).All(); len(members) != 2 {
				t.Fatalf("group members = %v, want direct and sub/node", members)
			}
			if requests.Load() != 1 {
				t.Fatalf("subscription requests = %d, want 1", requests.Load())
			}
		})
	}
}

func TestInitialSubscriptionFetchHonorsDNSRules(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"outbounds":[{"type":"http","tag":"node","server":"127.0.0.1","server_port":8080}]}`)
	}))
	defer server.Close()
	address, _ := url.Parse(server.URL)
	_, port, _ := net.SplitHostPort(address.Host)
	instance, _ := startupInstance(t, `{
		"log":{"disabled":true},
		"dns":{
		    "servers":[{"type":"hosts","tag":"empty","predefined":{}},{"type":"hosts","tag":"bootstrap","predefined":{"sub.test":["127.0.0.1"]}}],
		    "rules":[{"domain":"sub.test","action":"route","server":"bootstrap"}],"final":"empty"
		},
		"providers":[{"type":"remote","tag":"sub","url":"http://sub.test:`+port+`/sub"}],
		"outbounds":[{"type":"direct","tag":"direct"},{"type":"selector","tag":"proxy","providers":["sub"]}]
	}`)
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
}

func TestCachedSubscriptionStartsThroughOwnGroup(t *testing.T) {
	for _, groupType := range []string{"selector", "urltest", "fallback"} {
		t.Run(groupType, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				fmt.Fprint(w, `{"outbounds":[{"type":"http","tag":"node","server":"127.0.0.1","server_port":8080}]}`)
			}))
			defer server.Close()
			config := `{
				"log":{"disabled":true},
				"experimental":{"cache_file":{"enabled":true,"store_subscriptions":true,"path":` + strconv.Quote(filepath.Join(t.TempDir(), "cache.db")) + `}},
				"providers":[{"type":"remote","tag":"sub","url":` + strconv.Quote(server.URL) + `,"download_detour":"direct"}],
				"outbounds":[{"type":"direct","tag":"direct"},{"type":` + strconv.Quote(groupType) + `,"tag":"proxy","providers":["sub"]},{"type":"startup-probe","tag":"tunnel","detour":"proxy"}]
			}`
			first, _ := startupInstance(t, config)
			if err := first.Start(); err != nil {
				t.Fatal(err)
			}
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}
			server.Close()
			config = strings.ReplaceAll(config, `"download_detour":"direct"`, `"download_detour":"proxy"`)
			second, _ := startupInstance(t, config)
			if err := second.Start(); err != nil {
				t.Fatal(err)
			}
			if requests.Load() != 1 {
				t.Fatalf("subscription requests = %d, want only the initial fetch", requests.Load())
			}
		})
	}
}

func TestStartupLoadsRemoteDNSRuleSetMetadata(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"version":3,"rules":[{"ip_cidr":["192.0.2.0/24"]}]}`)
	}))
	defer server.Close()
	instance, ctx := startupInstance(t, `{
		"log":{"disabled":true},
		"dns":{"servers":[{"type":"hosts","tag":"hosts"}],"rules":[{"rule_set":"subnets","server":"hosts"}]},
		"route":{"rule_set":[{"type":"remote","tag":"subnets","format":"source","url":`+strconv.Quote(server.URL)+`,"download_detour":"direct"}]},
		"outbounds":[{"type":"direct","tag":"direct"}]
	}`)
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	ruleSet, loaded := service.FromContext[adapter.Router](ctx).RuleSet("subnets")
	if !loaded || !ruleSet.Metadata().ContainsIPCIDRRule {
		t.Fatal("remote DNS rule-set did not load its IP metadata")
	}
}
