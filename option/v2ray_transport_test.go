package option

import (
	"context"
	"reflect"
	"testing"

	"github.com/sagernet/sing-box/schema"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

func TestTransportSchemaIncludesRuntimeVariants(t *testing.T) {
	content, err := schema.Generate(context.Background(), reflect.TypeFor[V2RayTransportOptions]())
	require.NoError(t, err)
	var root schema.Node
	require.NoError(t, json.Unmarshal(content, &root))
	definition, ok := root.Defs.Get("V2RayTransport")
	require.True(t, ok)
	variants := make(map[string]*schema.Node)
	for _, variant := range definition.OneOf {
		discriminator, ok := variant.Properties.Get("type")
		require.True(t, ok)
		variants[discriminator.Const.(string)] = variant
	}
	for _, transportType := range []string{"http", "ws", "quic", "grpc", "httpupgrade", "xhttp"} {
		t.Run(transportType, func(t *testing.T) {
			var transport V2RayTransportOptions
			require.NoError(t, json.Unmarshal([]byte(`{"type":"`+transportType+`"}`), &transport))
			require.Contains(t, variants, transport.Type, "runtime transport is rejected by every schema alternative")
			require.Equal(t, []string{"type"}, variants[transport.Type].Required, "runtime defaults must stay optional")
		})
	}
	if xhttp := variants["xhttp"]; xhttp != nil {
		for _, field := range []string{"path", "mode", "download", "xmux", "x_padding_bytes"} {
			_, ok := xhttp.Properties.Get(field)
			require.True(t, ok, "missing XHTTP field %s", field)
		}
	}
}

// An XHTTP leg that names no padding range gets Xray's, 100 to 1000 bytes, which an Xray server checks the
// requests against; a range with a bound of zero or less is refused, as Xray refuses it.
func TestXHTTPPaddingDefaultsAsXray(t *testing.T) {
	download := func(padding string) string {
		return `"download":{"server":"down.example","server_port":443` + padding + `}`
	}
	for _, padding := range []string{``, `,"x_padding_bytes":0`} {
		var transport V2RayTransportOptions
		content := `{"type":"xhttp","path":"/x"` + padding + `,` + download(padding) + `}`
		require.NoError(t, json.UnmarshalContext(context.Background(), []byte(content), &transport), content)
		require.Equal(t, Range[int]{From: 100, To: 1000}, transport.XHTTPOptions.XPaddingBytes, content)
		require.Equal(t, Range[int]{From: 100, To: 1000}, transport.XHTTPOptions.Download.XPaddingBytes, content)
	}
	for _, padding := range []string{`"0-100"`, `-1`} {
		for _, content := range []string{
			`{"type":"xhttp","x_padding_bytes":` + padding + `}`,
			`{"type":"xhttp","x_padding_bytes":"100-200",` + download(`,"x_padding_bytes":`+padding) + `}`,
		} {
			var transport V2RayTransportOptions
			err := json.UnmarshalContext(context.Background(), []byte(content), &transport)
			require.ErrorContains(t, err, "x_padding_bytes cannot be disabled", content)
		}
	}
}

// What can only fail every dial is refused when the configuration is read: a method that is no HTTP token,
// a download leg without its server or port.
func TestXHTTPRefusesWhatFailsEveryDial(t *testing.T) {
	for _, test := range []struct{ content, message string }{
		{`{"type":"xhttp","mode":"packet-up","uplink_http_method":"PO ST"}`, "uplink_http_method"},
		{`{"type":"xhttp","mode":"packet-up","download":{"server":"down.example","server_port":443,"uplink_http_method":"P\"UT"}}`, "uplink_http_method"},
		{`{"type":"xhttp","download":{"server_port":443}}`, "download: missing server"},
		{`{"type":"xhttp","download":{"server":"down.example"}}`, "download: missing server_port"},
	} {
		var transport V2RayTransportOptions
		require.ErrorContains(t, json.UnmarshalContext(context.Background(), []byte(test.content), &transport), test.message, test.content)
	}
	var transport V2RayTransportOptions
	require.NoError(t, json.UnmarshalContext(context.Background(), []byte(`{"type":"xhttp","mode":"packet-up","uplink_http_method":"put"}`), &transport))
	require.Equal(t, "PUT", transport.XHTTPOptions.UplinkHTTPMethod)
}
