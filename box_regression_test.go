package box_test

import (
	"context"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

func regressionBox(t *testing.T, config string) (*box.Box, error) {
	t.Helper()
	ctx, cancel := context.WithCancel(include.Context(context.Background()))
	t.Cleanup(cancel)
	opts, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(config))
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err == nil {
		t.Cleanup(func() { instance.Close() })
	}
	return instance, err
}

func TestCompatibleTagPreservesConfiguredProxy(t *testing.T) {
	instance, err := regressionBox(t, `{
		"log":{"disabled":true}, "route":{"final":"Compatible"},
		"outbounds":[{"type":"http","tag":"Compatible","server":"127.0.0.1","server_port":80}]
	}`)
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	require.Equal(t, "http", instance.Outbound().Default().Type())
}

func TestProviderCannotReplaceConfiguredProxy(t *testing.T) {
	_, err := regressionBox(t, `{
		"log":{"disabled":true}, "route":{"final":"sub/node"},
		"outbounds":[{"type":"http","tag":"sub/node","server":"127.0.0.1","server_port":80}],
		"providers":[{"type":"inline","tag":"sub","outbounds":[{"type":"direct","tag":"node"}]}]
	}`)
	require.ErrorContains(t, err, "provider outbound tag already exists: sub/node")
}

func TestSelectorDefaultMayComeFromProvider(t *testing.T) {
	instance, err := regressionBox(t, `{
		"log":{"disabled":true}, "route":{"final":"group"},
		"outbounds":[{"type":"direct","tag":"d"},
			{"type":"selector","tag":"group","providers":["sub"],"outbounds":["d"],"default":"sub/node"}],
		"providers":[{"type":"inline","tag":"sub","outbounds":[{"type":"http","tag":"node","server":"127.0.0.1","server_port":80}]}]
	}`)
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	group := instance.Outbound().Default().(adapter.OutboundGroup)
	require.Equal(t, "sub/node", group.Selected("tcp").Tag())
}

func TestFallbackDNSCanPrecedeItsServers(t *testing.T) {
	for _, servers := range []string{
		`{"type":"fallback","tag":"fallback","servers":["upstream"]},{"type":"udp","tag":"upstream","server":"1.1.1.1"}`,
		`{"type":"udp","tag":"upstream","server":"1.1.1.1"},{"type":"fallback","tag":"fallback","servers":["upstream"]}`,
	} {
		instance, err := regressionBox(t, `{"log":{"disabled":true},"dns":{"final":"fallback","servers":[`+servers+`]}}`)
		require.NoError(t, err)
		require.NoError(t, instance.Start())
	}
}
