package constant

import E "github.com/sagernet/sing/common/exceptions"

var ErrTLSRequired = E.New("TLS required")

// ErrUnsupportedAddressFamily describes a destination the outbound cannot carry,
// rather than a failure of its connection to the server.
var ErrUnsupportedAddressFamily = E.New("unsupported destination address family")

var ErrQUICNotIncluded = E.New(`QUIC is not included in this build, rebuild with -tags with_quic`)
