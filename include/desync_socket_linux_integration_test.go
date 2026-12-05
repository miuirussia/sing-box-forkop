//go:build linux && integration

package include

import (
	"context"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

func TestDesyncSYNFakePreservesExplicitSourceBinding(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("SYN fake requires CAP_NET_RAW")
	}
	for _, family := range []struct{ name, network, server, source, field string }{
		{name: "IPv4", network: "tcp4", server: "127.0.0.1:0", source: "127.0.0.2", field: "inet4_bind_address"},
		{name: "IPv6", network: "tcp6", server: "[::1]:0", source: "::1", field: "inet6_bind_address"},
	} {
		for _, adaptive := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/adaptive=%v", family.name, adaptive), func(t *testing.T) {
				server, err := net.Listen(family.network, family.server)
				if err != nil {
					t.Fatal(err)
				}
				defer server.Close()
				accepted := make(chan net.Conn, 1)
				go func() {
					conn, err := server.Accept()
					if err == nil {
						accepted <- conn
					}
				}()
				instance := regressionBox(t, fmt.Sprintf(`{"log":{"disabled":true},"outbounds":[{"type":"desync","tag":"dpi","profiles":[],"auto_tune":%v,"adaptive":{"candidates":[]},"%s":%q,"routing_mark":65280,"socket":{"syndata":"zero4"}}]}`, adaptive, family.field, family.source))
				out, _ := instance.Outbound().Outbound("dpi")
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				conn, err := out.DialContext(ctx, family.network, M.ParseSocksaddr(server.Addr().String()))
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if got := M.SocksaddrFromNet(conn.LocalAddr()).Addr.String(); got != family.source {
					t.Fatalf("source=%s want %s", got, family.source)
				}
				select {
				case peer := <-accepted:
					defer peer.Close()
					if peer.RemoteAddr().String() != conn.LocalAddr().String() {
						t.Fatal("source tuple changed")
					}
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			})
		}
	}
}
