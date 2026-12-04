package desync

import "fmt"

func flightHostname(b []byte) (hostPositions, error) {
	if initialTLSRecord(b) {
		v, ok, err := clientHello(b)
		if err != nil {
			return hostPositions{}, err
		}
		if !ok {
			return hostPositions{}, fmt.Errorf("desync: incomplete ClientHello")
		}
		return tlsPositions(v)
	}
	return httpPositions(b)
}
