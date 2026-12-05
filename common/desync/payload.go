package desync

import (
	"crypto"
	"crypto/aes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math/big"

	"github.com/sagernet/sing-box/common/qtls"
	"github.com/sagernet/sing-box/option"
	"golang.org/x/crypto/hkdf"
)

func resolveStageBlob(real []byte, stage option.DesyncStage) ([]byte, error) {
	mods := stage.TLSMod
	host := "www.google.com"
	if len(stage.SNIPool) > 0 {
		index, err := rand.Int(rand.Reader, big.NewInt(int64(len(stage.SNIPool))))
		if err != nil {
			return nil, err
		}
		host = stage.SNIPool[index.Int64()]
		if mods != "" {
			mods += ","
		}
		mods += "sni=" + host
	}
	switch stage.Blob {
	case "udp_opaque":
		data := make([]byte, 24)
		_, err := rand.Read(data)
		return data, err
	case "quic_initial", "quic_initial_v2":
		return buildQUICInitial(host, stage.Blob == "quic_initial_v2")
	default:
		return resolveBlob(real, stage.Blob, mods)
	}
}

// buildQUICInitial derives public Initial keys and authenticates a fresh CRYPTO
// frame. It never mutates the caller's authenticated QUIC packet.
func buildQUICInitial(host string, v2 bool) ([]byte, error) {
	hello, err := chainTLSBlob(nil, "fake_default_tls", "rnd,sni="+host)
	if err != nil {
		return nil, err
	}
	view, complete, err := clientHello(hello)
	if err != nil || !complete {
		return nil, fmt.Errorf("desync: invalid generated ClientHello")
	}
	frames := []byte{6, 0}
	frames = appendQUICVarint(frames, uint64(len(view.handshake)))
	frames = append(frames, view.handshake...)
	var cid [8]byte
	if _, err = rand.Read(cid[:]); err != nil {
		return nil, err
	}
	var sourceCID [8]byte
	if _, err = rand.Read(sourceCID[:]); err != nil {
		return nil, err
	}
	salt, keyLabel, ivLabel, hpLabel := qtls.SaltV1, qtls.HKDFLabelKeyV1, qtls.HKDFLabelIVV1, qtls.HKDFLabelHeaderProtectionV1
	version, first := uint32(qtls.Version1), byte(0xc0)
	if v2 {
		salt, keyLabel, ivLabel, hpLabel = qtls.SaltV2, qtls.HKDFLabelKeyV2, qtls.HKDFLabelIVV2, qtls.HKDFLabelHeaderProtectionV2
		version, first = qtls.Version2, 0xd0
	}
	initial := hkdf.Extract(crypto.SHA256.New, cid[:], salt)
	secret := qtls.HKDFExpandLabel(crypto.SHA256, initial, nil, "client in", 32)
	key := qtls.HKDFExpandLabel(crypto.SHA256, secret, nil, keyLabel, 16)
	iv := qtls.HKDFExpandLabel(crypto.SHA256, secret, nil, ivLabel, 12)
	hp := qtls.HKDFExpandLabel(crypto.SHA256, secret, nil, hpLabel, 16)
	// A distinct fake source CID keeps its replies separate even when the real
	// client uses an empty CID. 26 bytes precede the packet number.
	size := max(1200, 26+1+len(frames)+16)
	frames = append(frames, make([]byte, size-26-1-16-len(frames))...)
	header := []byte{first}
	header = binary.BigEndian.AppendUint32(header, version)
	header = append(header, 8)
	header = append(header, cid[:]...)
	header = append(header, 8)
	header = append(header, sourceCID[:]...)
	header = append(header, 0)
	header = appendQUICVarint(header, uint64(1+len(frames)+16))
	pn := len(header)
	header = append(header, 0)
	aead := qtls.AEADAESGCMTLS13(key, iv)
	packet := aead.Seal(header, make([]byte, aead.NonceSize()), frames, header)
	block, err := aes.NewCipher(hp)
	if err != nil {
		return nil, err
	}
	var mask [16]byte
	block.Encrypt(mask[:], packet[pn+4:pn+20])
	packet[0] ^= mask[0] & 15
	packet[pn] ^= mask[1]
	return packet, nil
}

func appendQUICVarint(b []byte, n uint64) []byte {
	if n < 64 {
		return append(b, byte(n))
	}
	if n < 16384 {
		return append(b, byte(n>>8)|0x40, byte(n))
	}
	return binary.BigEndian.AppendUint32(b, uint32(n)|0x80000000)
}
