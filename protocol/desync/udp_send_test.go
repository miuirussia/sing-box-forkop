package desync

import (
	"context"
	"encoding/binary"
	"net"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	engine "github.com/sagernet/sing-box/common/desync"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
)

type feedbackPacketConn struct {
	net.PacketConn
	write func([]byte, net.Addr) (int, error)
	read  func([]byte) (int, net.Addr, error)
}

func (c *feedbackPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) { return c.write(p, addr) }
func (c *feedbackPacketConn) ReadFrom(p []byte) (int, net.Addr, error)     { return c.read(p) }
func (*feedbackPacketConn) Close() error                                   { return nil }

func TestUDPFeedbackRequiresSuccessfulActualSend(t *testing.T) {
	for _, scenario := range []string{"send error", "short write", "transform error", "fake error", "fast success", "fast failure", "fast STUN error", "timeout"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := adaptiveForTest(t)
				a.options.Adaptive.Timeout = badoption.Duration(time.Second)
				recipe := option.DesyncOptions{Profiles: []option.DesyncProfile{}}
				if scenario == "transform error" {
					recipe.Profiles = []option.DesyncProfile{{Network: "udp", Stages: []option.DesyncStage{{Kind: "fake", Blob: "stun", IPv6Ext: "hopbyhop"}}}}
				}
				if scenario == "fake error" {
					recipe.Profiles = []option.DesyncProfile{{Network: "udp", Stages: []option.DesyncStage{{Kind: "fake", Blob: "stun"}}}}
				}
				a.setCatalog([]option.DesyncOptions{recipe})
				h := &Outbound{options: a.options, udpAdaptive: a}
				destination := M.ParseSocksaddr("192.0.2.1:443")
				payload := initialForLearning()
				if scenario == "fast success" || scenario == "fast failure" || scenario == "fast STUN error" {
					payload = make([]byte, 20)
					payload[1] = 1
					binary.BigEndian.PutUint32(payload[4:], 0x2112a442)
					copy(payload[8:], "real-request")
				}
				key, _ := udpRequestKey(payload)
				peer := new(feedbackPacketConn)
				var wrapped net.PacketConn
				peer.read = func(b []byte) (int, net.Addr, error) {
					reply := replyForTest(key, 32)
					if scenario == "fast STUN error" {
						reply[1] |= 0x10
					}
					return copy(b, reply), destination.UDPAddr(), nil
				}
				peer.write = func(b []byte, _ net.Addr) (int, error) {
					switch scenario {
					case "fast success", "fast failure", "fast STUN error":
						if _, _, err := wrapped.ReadFrom(make([]byte, 1024)); err != nil {
							t.Fatal(err)
						}
						if len(a.Stats().Entries) != 0 {
							t.Error("reply promoted before actual send completed")
						}
						if scenario == "fast success" || scenario == "fast STUN error" {
							return len(b), nil
						}
					case "short write":
						return len(b) - 1, nil
					case "timeout":
						return len(b), nil
					}
					return 0, syscall.ENETUNREACH
				}
				var err error
				wrapped, err = engine.NewPacketConnWithCallbacks(context.Background(), peer, a.options, h.udpCallbacks(context.Background(), destination, destination))
				if err != nil {
					t.Fatal(err)
				}
				defer wrapped.Close()
				if scenario == "timeout" {
					blockUDPRead(t, peer, func() ([]byte, error) {
						b := make([]byte, 1024)
						n, _, err := wrapped.ReadFrom(b)
						return b[:n], err
					})
				}
				n, err := wrapped.WriteTo(payload, destination.UDPAddr())
				if scenario == "short write" && (n != len(payload)-1 || err != nil) {
					t.Fatalf("direct UDP byte semantics changed: %d %v", n, err)
				}
				time.Sleep(2 * time.Second)
				entry := a.Stats().Entries[destinationKeys(destination, 0)[0]]
				switch scenario {
				case "fast success":
					if entry == nil || entry.Strategies[a.catalogIDs[0]].Verified != 1 {
						t.Fatal("fast correlated reply lost after successful send")
					}
				case "fast STUN error":
					if entry == nil {
						t.Fatal("fast correlated STUN error was not observed")
					}
					score := entry.Strategies[a.catalogIDs[0]]
					if score.Handshakes != 1 || score.Verified != 0 || score.Success != 0 || score.Failure != 0 {
						t.Fatalf("STUN error became verified success or timeout: %+v", score)
					}
				case "timeout":
					if entry == nil || entry.Strategies[a.catalogIDs[0]].Failure != 1 || entry.Strategies[a.catalogIDs[0]].QUICLastFailure.IsZero() {
						t.Fatal("successfully sent unanswered QUIC lost timeout feedback")
					}
				default:
					if entry != nil {
						t.Fatalf("unsent or failed exchange changed learning: %+v", entry)
					}
				}
				if a.Stats().Active != 0 {
					t.Fatal("send result leaked probe permit")
				}
			})
		})
	}
}
