# third_party

Dependencies this core patches. Each directory is the module as the Go module
proxy serves it at the version upstream sing-box requires, less the paths
`release/forkop/prune.list` drops, plus the commits on top of it. `go.mod` keeps
upstream's `require` line and replaces the module with the directory;
`release/forkop/third-party.sh` moves a directory to another version, and
`release/forkop/check-tree.sh` checks this table against `go.mod`.

| Directory | Module | Version | Module hash |
| --- | --- | --- | --- |
| wireguard-go | github.com/sagernet/wireguard-go | v0.0.8-0.20261213132850-1f513125c8ed | h1:uROV0cvkwRbB1AuLWEftPfeyhhJVh5PWTTbIkoWANCE= |
| gvisor | github.com/sagernet/gvisor | v0.0.0-20260727.0-sing-box-mod.1 | h1:IdQ7yTKkB2wv8txwshxUroPlO4npOYAV71xb7xQ7Lys= |
| netlink | github.com/sagernet/netlink | v0.0.0-20261125120807-b006b90aa077 | h1:L1pxwVWz02wU/ojtL/TpR9jfT/LUsDlP7AoXrc2SX+0= |
| sing-openvpn | github.com/sagernet/sing-openvpn | v0.1.1-0.20261217042010-ab47cee6201b | h1:S6yhat9RqbOV7oWQyq22BpRbmlLMc4WyeMu1fKwK+Eo= |
| sing-vmess | github.com/sagernet/sing-vmess | v0.2.9-0.20261215040148-b26a184b5b73 | h1:PZBIiHSZWrVUZ+om5oVSfrB0C5wQ3Q+JT+m4qzXeiNk= |
| cronet-go | github.com/sagernet/cronet-go | v0.0.0-20261219121230-29b0a1b87e3e | h1:HxCkfcZYn/FYfELVJQj0DZzQfxEYSas4+0NWUXab5bA= |
| sing-tun | github.com/sagernet/sing-tun | v0.9.7-0.20261217104837-1f4fbb5fdec8 | h1:3mONe5uRBhihprpMiovo3tdUjjyO5y2nP+pzeEeIri4= |

cronet-go's Unix UDP transport relay uses the native library's existing
two-byte length framing over a stream socket pair. This delivers EOF to the
specific retired QUIC session even when it is quiet; a client-wide reset could
also close sessions already opened on a newer detour. The public Go client has
no per-session invalidation or relay socket factory hook, so this runtime package
is carried locally. The separately versioned native libraries remain upstream.
