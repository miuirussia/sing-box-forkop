package desync

import (
	"fmt"
	"github.com/sagernet/sing-box/common/tlsspoof"
	"github.com/sagernet/sing-box/option"
	"time"
)

func (c *Conn) flushOOB(b []byte, stage option.DesyncStage) error {
	cuts := chainCuts(b, stage.Pos)
	if len(cuts) == 0 {
		return writeAll(applicationWriter{c}, b)
	}
	cut := cuts[0]
	if stage.Kind == "oob" {
		if err := writeAll(applicationWriter{c}, b[:cut]); err != nil {
			return err
		}
		if err := c.check(); err != nil {
			return err
		}
		if err := writeUrgent(c.Conn); err != nil {
			return err
		}
		if err := c.pause(time.Duration(stage.Delay)); err != nil {
			return err
		}
		return writeAll(applicationWriter{c}, b[cut:])
	}
	if cut > 65534 {
		return fmt.Errorf("desync: urgent disorder position exceeds the TCP urgent pointer")
	}
	wire := make([]byte, 0, len(b)+1)
	wire = append(wire, b[:cut]...)
	wire = append(wire, 0)
	wire = append(wire, b[cut:]...)
	if err := c.raw.Prepare(false); err != nil {
		return err
	}
	if err := c.raw.QueueUrgent(wire, cut); err != nil {
		return err
	}
	for _, packet := range []tlsspoof.DesyncPacket{
		{Payload: wire[cut+1:], Offset: cut + 1, ApplicationData: true},
		{Payload: wire[:cut+1], Urgent: true, ApplicationData: true},
	} {
		if err := c.check(); err != nil {
			return err
		}
		if err := c.raw.Send(packet); err != nil {
			return err
		}
		if err := c.pause(time.Duration(stage.Delay)); err != nil {
			return err
		}
	}
	return c.raw.Close()
}
