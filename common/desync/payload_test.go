package desync

import (
	"bytes"
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	"github.com/sagernet/sing-box/option"
)

func TestGeneratedQUICInitialCarriesSelectedSNI(t *testing.T) {
	for _, name := range []string{"quic_initial", "quic_initial_v2"} {
		t.Run(name, func(t *testing.T) {
			stage := option.DesyncStage{Kind: "fake", Blob: name, SNIPool: []string{"decoy.example.org"}}
			first, err := resolveStageBlob(nil, stage)
			if err != nil {
				t.Fatal(err)
			}
			second, err := resolveStageBlob(nil, stage)
			if err != nil {
				t.Fatal(err)
			}
			if len(first) < 1200 || !IsQUICInitial(first) || bytes.Equal(first, second) {
				t.Fatal("fake is not a fresh padded Initial")
			}
			var metadata adapter.InboundContext
			if err := sniff.QUICClientHello(context.Background(), &metadata, first); err != nil {
				t.Fatal(err)
			}
			if metadata.Domain != "decoy.example.org" {
				t.Fatalf("SNI=%q", metadata.Domain)
			}
		})
	}
}

func TestFakeSNIIsRemovedWithoutChangingOriginal(t *testing.T) {
	original := testHello(t, "original.example.org")
	saved := append([]byte(nil), original...)
	fake, err := chainTLSBlob(original, "reasm_data", "sni_del")
	if err != nil {
		t.Fatal(err)
	}
	view, complete, err := clientHello(fake)
	if err != nil || !complete {
		t.Fatalf("invalid rebuilt hello: %v", err)
	}
	parsed, err := parseFakeTLSHello(view.handshake)
	if err != nil {
		t.Fatal(err)
	}
	for _, extension := range parsed.extensions {
		if extension.typeID == 0 {
			t.Fatal("SNI extension remains")
		}
	}
	if !bytes.Equal(original, saved) || len(fake) >= len(original) {
		t.Fatal("original changed or SNI was not removed")
	}
}
