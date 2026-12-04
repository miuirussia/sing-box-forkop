package desync

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
)

func TestPinnedBlobManifest(t *testing.T) {
	data, err := os.ReadFile("blobs/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest map[string]struct {
		Size   int
		SHA256 string
	}
	if err = json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	for name, entry := range manifest {
		data, err := resolveBlob(nil, name, "")
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if len(data) != entry.Size || hex.EncodeToString(sum[:]) != entry.SHA256 {
			t.Fatalf("blob %s differs from pinned source", name)
		}
	}
}

func TestFlowsealOverlapPattern(t *testing.T) {
	real := testHello(t, "www.google.com")
	off := false
	o, err := option.NormalizeDesyncOptions(option.DesyncOptions{Preset: "flowseal-youtube", AutoTune: &off})
	if err != nil {
		t.Fatal(err)
	}
	profile := selectProfile(o, "tcp", &net.TCPAddr{Port: 443}, "tls_client_hello")
	packets, consumed, err := chainPlan(real, profile.Stages, 0)
	if err != nil {
		t.Fatal(err)
	}
	pattern, err := resolveBlob(real, "tls_google", "")
	if err != nil {
		t.Fatal(err)
	}
	if consumed != len(real) || len(packets) != 2 || packets[0].Offset != -681 || !bytes.Equal(packets[0].Payload[:681], pattern) || packets[0].Payload[681] != real[0] || packets[1].Offset != 1 {
		t.Fatal("Flowseal sequence overlap pattern/order differs")
	}
}

func TestNativeProfilesTLSHandshake(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { data, _ := io.ReadAll(r.Body); _, _ = w.Write(data) }))
	defer server.Close()
	for _, name := range []string{"split", "tlsrec"} {
		t.Run(name, func(t *testing.T) {
			off := false
			options, err := option.NormalizeDesyncOptions(option.DesyncOptions{Preset: name, AutoTune: &off})
			if err != nil {
				t.Fatal(err)
			}
			conn, err := net.DialTimeout("tcp", server.Listener.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			wrapped, err := NewConn(context.Background(), conn, options)
			if err != nil {
				conn.Close()
				t.Fatal(err)
			}
			client := tls.Client(wrapped, &tls.Config{ServerName: "www.example.com", InsecureSkipVerify: true})
			defer client.Close()
			_ = client.SetDeadline(time.Now().Add(2 * time.Second))
			if err = client.HandshakeContext(context.Background()); err != nil {
				t.Fatal(err)
			}
			payload := []byte("original body\x00\xff")
			req, _ := http.NewRequest("POST", server.URL, bytes.NewReader(payload))
			req.Close = true
			if err = req.Write(client); err != nil {
				t.Fatal(err)
			}
			response, err := http.ReadResponse(bufio.NewReader(client), req)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil || !bytes.Equal(body, payload) {
				t.Fatalf("application bytes changed: %q %v", body, err)
			}
		})
	}
}

func TestUDPProgramsBothAPIs(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		for _, packet := range []bool{false, true} {
			t.Run(network+"/packet="+strconv.FormatBool(packet), func(t *testing.T) {
				listen := "127.0.0.1:0"
				if network == "udp6" {
					listen = "[::1]:0"
				}
				target, err := net.ListenPacket(network, listen)
				if err != nil {
					t.Skip(err)
				}
				defer target.Close()
				options := option.DesyncOptions{Profiles: []option.DesyncProfile{{Network: "udp", OutRange: "2:2", Stages: []option.DesyncStage{{Kind: "fake", Blob: "hex:46414b45", Repeats: 2}, {Kind: "udplen", Increment: 3, Pattern: "hex:6162"}}}}}
				var send func([]byte) (int, error)
				if packet {
					socket, err := net.ListenPacket(network, listen)
					if err != nil {
						t.Fatal(err)
					}
					wrapped, err := NewPacketConn(context.Background(), socket, options)
					if err != nil {
						socket.Close()
						t.Fatal(err)
					}
					defer wrapped.Close()
					send = func(b []byte) (int, error) { return wrapped.WriteTo(b, target.LocalAddr()) }
				} else {
					socket, err := net.Dial(network, target.LocalAddr().String())
					if err != nil {
						t.Fatal(err)
					}
					wrapped, err := NewUDPConn(context.Background(), socket, options)
					if err != nil {
						socket.Close()
						t.Fatal(err)
					}
					defer wrapped.Close()
					send = wrapped.Write
				}
				for range 3 {
					if n, err := send([]byte("real")); err != nil || n != 4 {
						t.Fatalf("send: %d %v", n, err)
					}
				}
				_ = target.SetReadDeadline(time.Now().Add(time.Second))
				var source string
				for _, want := range []string{"real", "FAKE", "FAKE", "realaba", "real"} {
					buffer := make([]byte, 128)
					n, addr, err := target.ReadFrom(buffer)
					if err != nil {
						t.Fatal(err)
					}
					if source == "" {
						source = addr.String()
					}
					if string(buffer[:n]) != want || addr.String() != source {
						t.Fatalf("received %q from %s; want %q from %s", buffer[:n], addr, want, source)
					}
				}
			})
		}
	}
}

func TestUDPPlanOrderedMutationAndBounds(t *testing.T) {
	original := []byte("real")
	actions, wire, err := planUDP(original, []option.DesyncStage{{Kind: "fake", Blob: "reasm_data"}, {Kind: "udplen", Increment: 3, Pattern: "hex:6162"}, {Kind: "fake", Blob: "reasm_data"}, {Kind: "udplen", Increment: -2}})
	if err != nil || string(actions[0].data) != "real" || string(actions[1].data) != "realaba" || string(wire) != "reala" || string(original) != "real" {
		t.Fatalf("ordered UDP program: %q %v", wire, err)
	}
	actions, wire, err = planUDP(original, []option.DesyncStage{{Kind: "fake", Blob: "zero4"}, {Kind: "udplen", Increment: 65507}})
	if err == nil || actions != nil || wire != nil {
		t.Fatal("oversized plan must fail before any fake can be sent")
	}
}

func TestProfileSelectionAndPayloadFilters(t *testing.T) {
	o := option.DesyncOptions{Profiles: []option.DesyncProfile{
		{Name: "discord", Network: "udp", Ports: []string{"19294-19344", "50000-50100"}, Payload: []string{"stun", "discord_ip_discovery"}},
		{Name: "quic", Network: "udp", Ports: []string{"443"}, Payload: []string{"quic_initial"}},
		{Name: "http", Network: "tcp", Payload: []string{"http_req"}},
	}}
	for _, tc := range []struct {
		network       string
		port          int
		payload, name string
	}{{"udp", 50010, "stun", "discord"}, {"udp", 443, "quic_initial", "quic"}, {"udp", 443, "stun", ""}, {"udp", 50010, "unknown", ""}, {"tcp", 80, "http_req", "http"}, {"tcp", 80, "unknown", ""}} {
		p := selectProfile(o, tc.network, &net.UDPAddr{Port: tc.port}, tc.payload)
		if tc.name == "" {
			if p != nil {
				t.Fatal("unmatched traffic selected a profile")
			}
		} else if p == nil || p.Name != tc.name {
			t.Fatalf("selected %+v, want %s", p, tc.name)
		}
	}
	discord := make([]byte, 74)
	discord[1] = 1
	discord[3] = 70
	if udpPayloadType(discord) != "discord_ip_discovery" {
		t.Fatal("Discord discovery not recognized")
	}
	quic, err := resolveBlob(nil, "quic_google", "")
	if err != nil || udpPayloadType(quic) != "quic_initial" {
		t.Fatalf("Flowseal QUIC blob not recognized: %v", err)
	}
}

func TestFlowsealFakeTLSAutoHTTPPlan(t *testing.T) {
	off := false
	o, err := option.NormalizeDesyncOptions(option.DesyncOptions{Preset: "flowseal-fake-tls-auto", AutoTune: &off})
	if err != nil {
		t.Fatal(err)
	}
	real := []byte("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n")
	profile := selectProfile(o, "tcp", &net.TCPAddr{Port: 80}, "http_req")
	stages := matchingStages(profile.Stages, "http_req")
	packets, consumed, err := chainPlan(real, stages, 0)
	if err != nil {
		t.Fatal(err)
	}
	// The pinned HTTP recipe is tls_sferum ×11 then multidisorder.
	// zero4 and the generated TLS fake are scoped to TLS ClientHello only.
	fake, err := resolveBlob(real, "tls_sferum", "")
	if err != nil {
		t.Fatal(err)
	}
	if consumed != len(real) || len(packets) != 14 {
		t.Fatalf("HTTP recipe produced %d packets consuming %d bytes", len(packets), consumed)
	}
	for _, packet := range packets[:11] {
		if !bytes.Equal(packet.Payload, fake) || packet.Modifiers.Sequence != -10000 || packet.Modifiers.Ack != -66000 {
			t.Fatal("HTTP recipe has an extra TLS-only fake or wrong modifier")
		}
	}
}

func TestUDPRangeCountsEarlierUnmatchedPayloads(t *testing.T) {
	target, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	socket, err := net.Dial("udp4", target.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	options := option.DesyncOptions{Profiles: []option.DesyncProfile{{Network: "udp", Payload: []string{"stun"}, OutRange: "2:2", Stages: []option.DesyncStage{{Kind: "fake", Blob: "hex:46414b45"}}}}}
	wrapped, err := NewUDPConn(context.Background(), socket, options)
	if err != nil {
		socket.Close()
		t.Fatal(err)
	}
	defer wrapped.Close()
	stun := []byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	for _, data := range [][]byte{[]byte("unmatched probe"), stun} {
		if _, err = wrapped.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	_ = target.SetReadDeadline(time.Now().Add(time.Second))
	for _, want := range [][]byte{[]byte("unmatched probe"), []byte("FAKE"), stun} {
		buffer := make([]byte, 128)
		n, _, err := target.ReadFrom(buffer)
		if err != nil || !bytes.Equal(buffer[:n], want) {
			t.Fatalf("received %x; want %x: %v", buffer[:n], want, err)
		}
	}
}
