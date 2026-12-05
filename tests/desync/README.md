# Linux router stand

`netns.py` creates isolated client, router and server network namespaces and veth
links. It exercises the real SOCKS inbound and desync v2 outbound. Requirements:
Linux, root/CAP_NET_ADMIN/CAP_NET_RAW, Python 3, iproute2, nftables, tcpdump, openssl.
Processes, links and namespaces are cleaned up on success and failure. Existing
host routes and firewall rules are left alone.

```sh
go build -tags badlinkname,with_utls,tfogo_checklinkname0,with_clash_api,with_quic \
  -ldflags=-checklinkname=0 -o /tmp/desync-sing-box ./cmd/sing-box
sudo python3 tests/desync/netns.py --binary /tmp/desync-sing-box \
  --artifacts /tmp/desync-packets/plain
sudo python3 tests/desync/netns.py --binary /tmp/desync-sing-box \
  --nat --mtu 1280 --artifacts /tmp/desync-packets/nat
sudo python3 tests/desync/netns.py --binary /tmp/desync-sing-box \
  --ipv6 --artifacts /tmp/desync-packets/ipv6
```

The matrix checks native stream/TLS splitting and every supported raw TCP
operation with real TLS/HTTP. The server must receive the exact original request
and body. Packet captures check reverse sequence order, pattern overlap, exact
fake counts, checksum modifiers, route-observed TTL and the session source port.
It also tests pinned Flowseal presets, a TLS-record-plus-segment program, and STUN
fake TTL restoration. Namespace firewall rules reject packets that lose the
configured routing mark. NAT uses an invalid-state filter before forwarding.

`--modes split,multidisorder` narrows the operation matrix; preset and extra
program tests still run. `--impairments` adds TCP delay, loss and reordering.
UDP remains deterministic for packet-count assertions. `--artifacts` retains
configs, logs and captures; otherwise temporary files are removed.

Unit and local integration tests also cover IPv4/IPv6 UDP APIs, program filters,
real TLS handshakes, learning, retries, deadlines, cache and diagnostic API:

```sh
go test -race -tags integration,badlinkname,with_utls,tfogo_checklinkname0,with_clash_api,with_quic \
  -ldflags=-checklinkname=0 ./common/desync ./common/tlsspoof ./option \
  ./protocol/desync ./experimental/cachefile ./include ./cmd/sing-box ./experimental/clashapi
```

These checks establish transport correctness. Effectiveness against a particular
provider's DPI needs a separate test on that network.

Fragmented QUIC fallback has full System, GVisor and Mixed stack regressions for
IPv4/IPv6 and ports 443/8443. The standard integration suite covers System. Run all with the
optional stack enabled:

```sh
go test -race -count=1 -tags integration,badlinkname,with_utls,tfogo_checklinkname0,with_clash_api,with_quic,with_gvisor \
  -ldflags=-checklinkname=0 ./route
```

All paths verify quoted Initials, checksums, once-only notifications and
suppression after handshake success, cancellation and context deadline expiry,
including wrapped errors. GVisor/Mixed retain rejection for other routing errors
and socket timeouts. Protocol tests also cover real fragmented STARTTLS with
large certificate flights and UDP recipe isolation across cache reloads.

The matrix also covers socket OOB and raw urgent disorder, pre-SYN fake injection,
window clamping, SNI deletion, IP fragments, and (with `--ipv6`) IPv6 extension
fakes for TCP and UDP. The peer must receive exactly the original application
stream, including when urgent bytes use multiple TCP segments. `--impairments`
exercises kernel loss recovery for these stages.
