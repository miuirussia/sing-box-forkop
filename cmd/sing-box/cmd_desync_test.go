package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/include"
)

func TestDesyncCLIConversion(t *testing.T) {
	for _, args := range [][]string{{"capabilities"}, {"import", "preset=auto auto_tune=false"}, {"check", `{"preset":"split"}`}, {"export", `{"preset":"flowseal-general","auto_tune":false}`}, {"check", `{"profiles":[{"network":"tcp","stages":[{"kind":"tlsrec","pos":"6"},{"kind":"multisplit","pos":"1,midsld","seqovl":681,"seqovl_pattern":"tls_google"}]}]}`}} {
		cmd := newDesyncCommand()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if out.Len() == 0 {
			t.Fatalf("%v: empty output", args)
		}
		if args[0] != "export" && !json.Valid(out.Bytes()) {
			t.Fatalf("%v: invalid json %s", args, out.String())
		}
		if args[0] == "export" && !strings.Contains(out.String(), `"profiles"`) {
			t.Fatalf("export lost explicit false: %s", out.String())
		}
	}
}
func TestDesyncCLIHTTPProbe(t *testing.T) {
	globalCtx = include.Context(context.Background())
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(strings.Repeat("response", 1000)))
	}))
	defer server.Close()
	dir := t.TempDir()
	optionsFile := filepath.Join(dir, "strategy.json")
	if err := os.WriteFile(optionsFile, []byte(`{"preset":"split"}`), 0600); err != nil {
		t.Fatal(err)
	}
	outputFile := filepath.Join(dir, "result.json")
	cmd := newDesyncCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"probe", "--options", optionsFile, "--target", server.URL, "--protocol", "http", "--max-bytes", "1024", "--timeout", "2s", "--output", outputFile})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var result desyncProbeResult
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.Success || result.Bytes != 1024 || result.Status != 200 || requests != 1 {
		t.Fatalf("probe %+v requests=%d", result, requests)
	}
	saved, err := os.ReadFile(outputFile)
	if err != nil {
		t.Fatal(err)
	}
	var fileResult desyncProbeResult
	if err = json.Unmarshal(saved, &fileResult); err != nil || !fileResult.Success {
		t.Fatalf("saved result %s %v", saved, err)
	}
}
func TestDesyncCLIRejectsInvalidLimits(t *testing.T) {
	cmd := newDesyncCommand()
	cmd.SetArgs([]string{"probe", "--target", "127.0.0.1:443", "--timeout", "20s"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("accepted unbounded probe")
	}
}

func TestDesyncCLIProgramContract(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("raw TCP requires Linux")
	}
	input := `{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"zero4","tcp_seq":-10000,"tcp_ack":-66000,"repeats":6},{"kind":"multidisorder","pos":"1,midsld"}]}],"auto_tune":false}`
	run := func(verb, input string) string {
		t.Helper()
		cmd := newDesyncCommand()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{verb, input})
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	canonical := run("check", input)
	converted := run("check", run("export", canonical))
	if canonical != converted {
		t.Fatalf("program changed: %s -> %s", canonical, converted)
	}
	for _, input := range []string{`mode=split`, `preset=zapret-21`, `{"profiles":[{"network":"tcp","stages":[{"kind":"fake","blob":"absent"}]}]}`} {
		cmd := newDesyncCommand()
		cmd.SetArgs([]string{"check", input})
		if err := cmd.Execute(); err == nil {
			t.Fatal("obsolete or invalid program accepted")
		}
	}
}
