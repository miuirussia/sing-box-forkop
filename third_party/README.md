# third_party

Dependencies this core patches. Each directory is the module as the Go module
proxy serves it at the version upstream sing-box requires, less the paths
`release/forkop/prune.list` drops, plus the commits on top of it. `go.mod` keeps
upstream's `require` line and replaces the module with the directory;
`release/forkop/third-party.sh` moves a directory to another version, and
`release/forkop/check-tree.sh` checks this table against `go.mod`.

| Directory | Module | Version | Module hash |
| --- | --- | --- | --- |
| wireguard-go | github.com/sagernet/wireguard-go | v0.0.8-0.20261213132849-e688beddfd07 | h1:j+1gNEn/dAVieiqRh59yYE1P+KnY5O7PO5aWJgteNBU= |
| gvisor | github.com/sagernet/gvisor | v0.0.0-20260727.0-sing-box-mod.1 | h1:IdQ7yTKkB2wv8txwshxUroPlO4npOYAV71xb7xQ7Lys= |
| sing-openvpn | github.com/sagernet/sing-openvpn | v0.1.1-0.20261215040643-541f0c235023 | h1:Hn8xVqhz6g7LEUs4S6QC1cPNJcUshg7NdasGRK/oMXY= |
| sing-vmess | github.com/sagernet/sing-vmess | v0.2.9-0.20261130040717-f97239c0f17e | h1:jrWUeEsBpvIs3fSVfXUfLy3UbN0jPfgEqZbpptaLTiA= |
| cronet-go | github.com/sagernet/cronet-go | v0.0.0-20261126083600-ccefd17767e7 | h1:6CgKRtLYPHoiXcOHomImjCpyp11CkdS7ldu/kDdiwZY= |
| sing-tun | github.com/sagernet/sing-tun | v0.9.7-0.20261215065133-72d5a0b1f096 | h1:0+lAvCD5BJjmN5OefNCjLBtkyiCae2s+eHNs/srJ9MM= |

cronet-go's Unix UDP transport relay uses the native library's existing
two-byte length framing over a stream socket pair. This delivers EOF to the
specific retired QUIC session even when it is quiet; a client-wide reset could
also close sessions already opened on a newer detour. The public Go client has
no per-session invalidation or relay socket factory hook, so this runtime package
is carried locally. The separately versioned native libraries remain upstream.
