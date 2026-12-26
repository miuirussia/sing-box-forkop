// Copyright (c) 2026 hoaxisr. MIT license; see LICENSE.
package warpscout

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var cpsTokenRe = regexp.MustCompile(`<(\w+)(?:\s+([^>]*))?>`)

// CPSToRaw разворачивает CPS-строку сигнатуры (<b 0x…><r N><rc N><rd N><t>)
// в сырые байты пакета для C-сканера. Случайные части заполняются заново
// при каждом вызове — так же поступает модуль ядра на каждом рукопожатии.
func CPSToRaw(spec string) ([]byte, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	var out []byte
	for _, m := range cpsTokenRe.FindAllStringSubmatch(spec, -1) {
		tag, arg := strings.ToLower(m[1]), strings.TrimSpace(m[2])
		switch tag {
		case "b":
			h := strings.TrimPrefix(strings.TrimPrefix(arg, "0x"), "0X")
			b, err := hex.DecodeString(h)
			if err != nil {
				return nil, fmt.Errorf("CPS <b>: %w", err)
			}
			out = append(out, b...)
		case "r", "rc", "rd":
			n, err := strconv.Atoi(arg)
			if err != nil || n < 0 || n > 2048 {
				return nil, fmt.Errorf("CPS <%s %s>: неверная длина", tag, arg)
			}
			out = append(out, randomBytes(tag, n)...)
		case "t":
			var ts [4]byte
			binary.BigEndian.PutUint32(ts[:], uint32(time.Now().Unix()))
			out = append(out, ts[:]...)
		case "c":
			out = append(out, 0, 0, 0, 0)
		default:
			return nil, fmt.Errorf("CPS: неизвестный тег <%s>", tag)
		}
	}
	if len(out) > 1500 {
		return nil, fmt.Errorf("CPS: пакет %d байт больше 1500", len(out))
	}
	return out, nil
}

func randomBytes(tag string, n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	switch tag {
	case "rc":
		const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
		for i := range b {
			b[i] = letters[int(b[i])%len(letters)]
		}
	case "rd":
		for i := range b {
			b[i] = '0' + b[i]%10
		}
	}
	return b
}
