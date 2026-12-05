package tlsspoof

import "net"

// DesyncPacket describes one raw TCP segment relative to the initial snd_nxt.
// Fake segments ALWAYS end at or before snd_nxt. Fooling is additional to this
// invariant: a low TTL alone cannot guarantee that fake data stays out of TCP.
type DesyncPacket struct {
	// ApplicationData marks real stream segments for transmission observation;
	// it changes no packet bytes and must stay false for decoys.
	ApplicationData bool
	FakeLength      int
	Payload         []byte
	Offset          int
	Fake            bool
	// Decoy uses real sequence offsets but is ALWAYS checksum-invalid. It is
	// reserved for length-preserving host substitution, never kernel-queued.
	Decoy         bool
	Fooling       string
	TTL           int
	Window        int
	Fragment      int
	Overlap       int
	Urgent        bool
	UrgentPointer int
	IPv6Ext       string
	Modifiers     *DesyncPacketModifiers
}

// DesyncPacketModifiers applies exact per-stage Zapret2 increments. Sequence is
// relative to snd_nxt + Offset and Ack to receiveNext, with uint32 wrapping.
// Exact sequence changes require Fake=false; legacy fakes keep their protected
// sequence range. Timestamp changes only an already negotiated TS option.
type DesyncPacketModifiers struct {
	Sequence       int32
	Ack            int32
	Timestamp      int32
	TimestampFirst bool
	MD5            bool
	FlagsSet       uint8
	FlagsUnset     uint8
	BadSum         bool
	RandomIPID     bool
	ZeroIPID       bool
}

// NewDesyncSession requires an established socket which has not carried data.
func NewDesyncSession(conn net.Conn) (*DesyncSession, error) { return newDesyncSession(conn) }
