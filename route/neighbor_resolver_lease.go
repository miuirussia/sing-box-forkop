package route

import (
	"bufio"
	"cmp"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

func parseLeaseFile(path string, ipToMAC map[netip.Addr]net.HardwareAddr, ipToHostname map[netip.Addr]string, macToHostname map[string]string) {
	if isKeaLeaseFile(path) {
		parseKeaLeaseFiles(path, ipToMAC, ipToHostname, macToHostname)
		return
	}
	file, err := os.Open(path)
	if err != nil {
		return
	}
	defer file.Close()
	if strings.HasSuffix(path, "dhcpd_leases") {
		parseBootpdLeases(file, ipToMAC, ipToHostname, macToHostname)
		return
	}
	if strings.HasSuffix(path, "dhcpd.leases") {
		parseISCDhcpd(file, ipToMAC, ipToHostname, macToHostname)
		return
	}
	parseDnsmasqOdhcpd(file, ipToMAC, ipToHostname, macToHostname)
}

func ReloadLeaseFiles(leaseFiles []string) (leaseIPToMAC map[netip.Addr]net.HardwareAddr, ipToHostname map[netip.Addr]string, macToHostname map[string]string) {
	leaseIPToMAC = make(map[netip.Addr]net.HardwareAddr)
	ipToHostname = make(map[netip.Addr]string)
	macToHostname = make(map[string]string)
	for _, path := range leaseFiles {
		parseLeaseFile(path, leaseIPToMAC, ipToHostname, macToHostname)
	}
	return
}

func parseDnsmasqOdhcpd(file *os.File, ipToMAC map[netip.Addr]net.HardwareAddr, ipToHostname map[netip.Addr]string, macToHostname map[string]string) {
	now := time.Now().Unix()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "duid ") {
			continue
		}
		if strings.HasPrefix(line, "# ") {
			parseOdhcpdLine(line[2:], ipToMAC, ipToHostname, macToHostname)
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		expiry, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			continue
		}
		if expiry != 0 && expiry < now {
			continue
		}
		if strings.Contains(fields[1], ":") {
			mac, macErr := net.ParseMAC(fields[1])
			if macErr != nil {
				continue
			}
			address, addrOK := netip.AddrFromSlice(net.ParseIP(fields[2]))
			if !addrOK {
				continue
			}
			address = address.Unmap()
			ipToMAC[address] = mac
			hostname := fields[3]
			if hostname != "*" {
				ipToHostname[address] = hostname
				macToHostname[mac.String()] = hostname
			}
		} else {
			var mac net.HardwareAddr
			if len(fields) >= 5 {
				duid, duidErr := parseDUID(fields[4])
				if duidErr == nil {
					mac, _ = extractMACFromDUID(duid)
				}
			}
			address, addrOK := netip.AddrFromSlice(net.ParseIP(fields[2]))
			if !addrOK {
				continue
			}
			address = address.Unmap()
			if mac != nil {
				ipToMAC[address] = mac
			}
			hostname := fields[3]
			if hostname != "*" {
				ipToHostname[address] = hostname
				if mac != nil {
					macToHostname[mac.String()] = hostname
				}
			}
		}
	}
}

func parseOdhcpdLine(line string, ipToMAC map[netip.Addr]net.HardwareAddr, ipToHostname map[netip.Addr]string, macToHostname map[string]string) {
	fields := strings.Fields(line)
	if len(fields) < 5 {
		return
	}
	validTime, err := strconv.ParseInt(fields[4], 10, 64)
	if err != nil {
		return
	}
	if validTime == 0 {
		return
	}
	if validTime > 0 && validTime < time.Now().Unix() {
		return
	}
	hostname := fields[3]
	if hostname == "-" || strings.HasPrefix(hostname, `broken\x20`) {
		hostname = ""
	}
	if len(fields) >= 8 && fields[2] == "ipv4" {
		mac, macErr := net.ParseMAC(fields[1])
		if macErr != nil {
			return
		}
		addressField := fields[7]
		slashIndex := strings.IndexByte(addressField, '/')
		if slashIndex >= 0 {
			addressField = addressField[:slashIndex]
		}
		address, addrOK := netip.AddrFromSlice(net.ParseIP(addressField))
		if !addrOK {
			return
		}
		address = address.Unmap()
		ipToMAC[address] = mac
		if hostname != "" {
			ipToHostname[address] = hostname
			macToHostname[mac.String()] = hostname
		}
		return
	}
	var mac net.HardwareAddr
	duidHex := fields[1]
	duidBytes, hexErr := hex.DecodeString(duidHex)
	if hexErr == nil {
		mac, _ = extractMACFromDUID(duidBytes)
	}
	for i := 7; i < len(fields); i++ {
		addressField := fields[i]
		slashIndex := strings.IndexByte(addressField, '/')
		if slashIndex >= 0 {
			addressField = addressField[:slashIndex]
		}
		address, addrOK := netip.AddrFromSlice(net.ParseIP(addressField))
		if !addrOK {
			continue
		}
		address = address.Unmap()
		if mac != nil {
			ipToMAC[address] = mac
		}
		if hostname != "" {
			ipToHostname[address] = hostname
			if mac != nil {
				macToHostname[mac.String()] = hostname
			}
		}
	}
}

func parseISCDhcpd(file *os.File, ipToMAC map[netip.Addr]net.HardwareAddr, ipToHostname map[netip.Addr]string, macToHostname map[string]string) {
	scanner := bufio.NewScanner(file)
	var currentIP netip.Addr
	var currentMAC net.HardwareAddr
	var currentHostname string
	var currentActive bool
	var inLease bool
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "lease ") && strings.HasSuffix(line, "{") {
			ipString := strings.TrimSuffix(strings.TrimPrefix(line, "lease "), " {")
			parsed, addrOK := netip.AddrFromSlice(net.ParseIP(ipString))
			if addrOK {
				currentIP = parsed.Unmap()
				inLease = true
				currentMAC = nil
				currentHostname = ""
				currentActive = false
			}
			continue
		}
		if line == "}" && inLease {
			if currentActive && currentMAC != nil {
				ipToMAC[currentIP] = currentMAC
				if currentHostname != "" {
					ipToHostname[currentIP] = currentHostname
					macToHostname[currentMAC.String()] = currentHostname
				}
			} else {
				delete(ipToMAC, currentIP)
				delete(ipToHostname, currentIP)
			}
			inLease = false
			continue
		}
		if !inLease {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "hardware ethernet "); ok {
			macString := strings.TrimSuffix(rest, ";")
			parsed, macErr := net.ParseMAC(macString)
			if macErr == nil {
				currentMAC = parsed
			}
		} else if rest, ok := strings.CutPrefix(line, "client-hostname "); ok {
			hostname := strings.TrimSuffix(rest, ";")
			hostname = strings.Trim(hostname, "\"")
			if hostname != "" {
				currentHostname = hostname
			}
		} else if rest, ok := strings.CutPrefix(line, "binding state "); ok {
			state := strings.TrimSuffix(rest, ";")
			currentActive = state == "active"
		}
	}
}

type keaLease struct {
	address  netip.Addr
	mac      net.HardwareAddr
	hostname string
	order    int
}

var keaLeaseFileSuffixes = [...]string{".completed", ".2", ".1", ""}

func isKeaLeaseFile(path string) bool {
	return strings.HasSuffix(path, "kea-leases4.csv") || strings.HasSuffix(path, "kea-leases6.csv")
}

func leaseFileAvailable(path string) bool {
	suffixes := []string{""}
	if isKeaLeaseFile(path) {
		suffixes = keaLeaseFileSuffixes[:]
	}
	for _, suffix := range suffixes {
		info, err := os.Stat(path + suffix)
		if err == nil && info.Size() > 0 {
			return true
		}
	}
	return false
}

func parseKeaLeaseFiles(path string, ipToMAC map[netip.Addr]net.HardwareAddr, ipToHostname map[netip.Addr]string, macToHostname map[string]string) {
	// LFC publishes .completed before replacing .2 and removing .1. Open a
	// generation together with the primary journal and retry boundedly if any
	// of the paths changes during loading; open handles survive a rename.
	for attempt := 0; attempt < 3; attempt++ {
		var files [len(keaLeaseFileSuffixes)]*os.File
		for i, suffix := range keaLeaseFileSuffixes {
			files[i], _ = os.Open(path + suffix)
		}
		readers := []io.Reader{strings.NewReader("\n")}
		for i, file := range files {
			if file == nil || files[0] != nil && (i == 1 || i == 2) {
				continue
			}
			reader := bufio.NewReader(file)
			_, _ = reader.ReadString('\n') // Each generation has its own CSV header.
			readers = append(readers, reader, strings.NewReader("\n"))
		}
		var leases map[netip.Addr]keaLease
		if strings.HasSuffix(path, "kea-leases4.csv") {
			leases = parseKeaCSV4(io.MultiReader(readers...))
		} else {
			leases = parseKeaCSV6(io.MultiReader(readers...))
		}
		stable := true
		for i, file := range files {
			currentInfo, currentErr := os.Stat(path + keaLeaseFileSuffixes[i])
			if file == nil {
				stable = stable && os.IsNotExist(currentErr)
				continue
			}
			openedInfo, openedErr := file.Stat()
			if openedErr != nil || currentErr != nil || !os.SameFile(openedInfo, currentInfo) {
				stable = false
			}
			file.Close()
		}
		if stable || attempt == 2 {
			mergeKeaLeases(leases, ipToMAC, ipToHostname, macToHostname)
			return
		}
	}
}

func mergeKeaLeases(leases map[netip.Addr]keaLease, ipToMAC map[netip.Addr]net.HardwareAddr, ipToHostname map[netip.Addr]string, macToHostname map[string]string) {
	// Reduce each journal before merging it with other configured lease files.
	// Preserve journal order when several current addresses name the same MAC.
	current := make([]keaLease, 0, len(leases))
	for _, lease := range leases {
		current = append(current, lease)
	}
	slices.SortFunc(current, func(a, b keaLease) int { return cmp.Compare(a.order, b.order) })
	for _, lease := range current {
		if lease.mac != nil {
			ipToMAC[lease.address] = lease.mac
		}
		if lease.hostname != "" {
			ipToHostname[lease.address] = lease.hostname
			if lease.mac != nil {
				macToHostname[lease.mac.String()] = lease.hostname
			}
		}
	}
}

func parseKeaCSV4(file io.Reader) map[netip.Addr]keaLease {
	leases := make(map[netip.Addr]keaLease)
	scanner := bufio.NewScanner(file)
	var order int
	for scanner.Scan() {
		order++
		if order == 1 {
			continue
		}
		fields := strings.Split(scanner.Text(), ",")
		if len(fields) < 10 {
			continue
		}
		address, addrOK := netip.AddrFromSlice(net.ParseIP(fields[0]))
		if !addrOK {
			continue
		}
		address = address.Unmap()
		// Kea writes a zero lifetime as a deletion marker, even in state 0.
		if fields[9] != "0" || fields[3] == "0" {
			delete(leases, address)
			continue
		}
		var mac net.HardwareAddr
		if fields[1] != "" {
			var macErr error
			mac, macErr = net.ParseMAC(fields[1])
			if macErr != nil {
				continue
			}
		}
		leases[address] = keaLease{address: address, mac: mac, hostname: fields[8], order: order}
	}
	return leases
}

func parseKeaCSV6(file io.Reader) map[netip.Addr]keaLease {
	// Kea's memfile address index is unique across IPv6 lease types as well.
	leases := make(map[netip.Addr]keaLease)
	scanner := bufio.NewScanner(file)
	var order int
	for scanner.Scan() {
		order++
		if order == 1 {
			continue
		}
		fields := strings.Split(scanner.Text(), ",")
		if len(fields) < 14 {
			continue
		}
		address, addrOK := netip.AddrFromSlice(net.ParseIP(fields[0]))
		if !addrOK {
			continue
		}
		address = address.Unmap()
		if fields[13] != "0" || fields[2] == "0" {
			delete(leases, address)
			continue
		}
		var mac net.HardwareAddr
		if fields[12] != "" {
			mac, _ = net.ParseMAC(fields[12])
		}
		if mac == nil {
			duid, duidErr := hex.DecodeString(strings.ReplaceAll(fields[1], ":", ""))
			if duidErr == nil {
				mac, _ = extractMACFromDUID(duid)
			}
		}
		leases[address] = keaLease{address: address, mac: mac, hostname: fields[11], order: order}
	}
	return leases
}

func parseBootpdLeases(file *os.File, ipToMAC map[netip.Addr]net.HardwareAddr, ipToHostname map[netip.Addr]string, macToHostname map[string]string) {
	now := time.Now().Unix()
	scanner := bufio.NewScanner(file)
	var currentName string
	var currentIP netip.Addr
	var currentMAC net.HardwareAddr
	var currentLease int64
	var inBlock bool
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "{" {
			inBlock = true
			currentName = ""
			currentIP = netip.Addr{}
			currentMAC = nil
			currentLease = 0
			continue
		}
		if line == "}" && inBlock {
			if currentMAC != nil && currentIP.IsValid() {
				if currentLease == 0 || currentLease >= now {
					ipToMAC[currentIP] = currentMAC
					if currentName != "" {
						ipToHostname[currentIP] = currentName
						macToHostname[currentMAC.String()] = currentName
					}
				}
			}
			inBlock = false
			continue
		}
		if !inBlock {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		switch key {
		case "name":
			currentName = value
		case "ip_address":
			parsed, addrOK := netip.AddrFromSlice(net.ParseIP(value))
			if addrOK {
				currentIP = parsed.Unmap()
			}
		case "hw_address":
			typeAndMAC, hasSep := strings.CutPrefix(value, "1,")
			if hasSep {
				mac, macErr := net.ParseMAC(typeAndMAC)
				if macErr == nil {
					currentMAC = mac
				}
			}
		case "lease":
			leaseHex := strings.TrimPrefix(value, "0x")
			parsed, parseErr := strconv.ParseInt(leaseHex, 16, 64)
			if parseErr == nil {
				currentLease = parsed
			}
		}
	}
}
