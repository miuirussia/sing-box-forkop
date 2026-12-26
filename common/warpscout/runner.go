package warpscout

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"syscall"
	"time"
)

const EnginePath = "/usr/libexec/sing-box-forkop/warpscout"

type Parameters struct {
	PrivateKey           string   `json:"private_key"`
	PeerPublicKey        string   `json:"peer_public_key"`
	TunnelIP             string   `json:"tunnel_ip"`
	Reserved             [3]int   `json:"reserved"`
	Endpoints            []string `json:"endpoints"`
	MaxCandidates        int      `json:"max_candidates"`
	Concurrency          int      `json:"concurrency"`
	PPS                  int      `json:"pps"`
	TimeoutMS            int      `json:"timeout_ms"`
	DeadlineMS           int      `json:"deadline_ms"`
	MaxHits              int      `json:"max_hits"`
	AWG                  AWG      `json:"awg"`
	PingIP               string   `json:"ping_ip"`
	ProbeTrace           bool     `json:"probe_trace"`
	TraceIP              string   `json:"trace_ip"`
	TraceHost            string   `json:"trace_host"`
	RequireTrace         bool     `json:"require_trace"`
	EmitRejects          bool     `json:"emit_rejects"`
	DurabilityPings      int      `json:"durability_pings"`
	DurabilityIntervalMS int      `json:"durability_interval_ms"`
}

type AWG struct {
	JC   int       `json:"jc"`
	JMin int       `json:"jmin"`
	JMax int       `json:"jmax"`
	I    [5]string `json:"i"`
}

type Event struct {
	Type      string `json:"type"`
	Total     int    `json:"total"`
	Done      int    `json:"done"`
	Hits      int    `json:"hits"`
	PingMS    int64  `json:"ping_ms"`
	Reason    string `json:"reason"`
	Scanned   int    `json:"scanned"`
	ElapsedMS int64  `json:"elapsed_ms"`
	Aborted   bool   `json:"aborted"`
}

// Credentials go only to stdin. Child output is parsed, never returned as an
// error: even a broken or replaced engine cannot echo account keys into LuCI.
func Run(ctx context.Context, path string, parameters Parameters, report func(Event)) error {
	input, err := json.Marshal(parameters)
	if err != nil {
		return err
	}
	command := exec.CommandContext(ctx, path)
	command.Stdin = bytes.NewReader(input)
	command.Stderr = io.Discard
	command.Cancel = func() error { return command.Process.Signal(syscall.Signal(15)) }
	command.WaitDelay = 3 * time.Second
	output := engineOutput{report: report}
	command.Stdout = &output
	if err = command.Start(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("WARP scanner is unavailable; reinstall sing-box-forkop")
	}
	waitErr := command.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	output.finish()
	if output.invalid || waitErr != nil {
		return errors.New("WARP scanner failed")
	}
	return nil
}

// Let exec own the stdout copier: WaitDelay can then close and join it even
// when a child exits without closing every copy of its output descriptor.
type engineOutput struct {
	report  func(Event)
	line    []byte
	discard bool
	invalid bool
}

func (o *engineOutput) Write(p []byte) (int, error) {
	size := len(p)
	for len(p) > 0 {
		end := bytes.IndexByte(p, '\n')
		length := len(p)
		if end >= 0 {
			length = end
		}
		if !o.discard {
			if len(o.line)+length > 1<<20 {
				o.invalid, o.discard, o.line = true, true, nil
			} else {
				o.line = append(o.line, p[:length]...)
			}
		}
		if end < 0 {
			break
		}
		o.finish()
		o.discard = false
		p = p[end+1:]
	}
	return size, nil
}

func (o *engineOutput) finish() {
	if !o.discard && len(o.line) > 0 {
		var event Event
		if json.Unmarshal(o.line, &event) != nil {
			o.invalid = true
		} else {
			switch event.Type {
			case "start", "hit", "reject", "progress", "done":
				o.report(event)
			default:
				o.invalid = true
			}
		}
	}
	o.line = o.line[:0]
}
