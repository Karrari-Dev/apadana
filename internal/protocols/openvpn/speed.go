package openvpn

import (
	"apadana.local/apadana/internal/domain/vpnpool"
	"net"
	"strconv"
	"strings"

	"apadana.local/apadana/internal/domain/command"
)

type SpeedLimit struct {
	Name string
	Kbps *int64
}

type SpeedLimiter interface {
	ApplySpeeds(limits []SpeedLimit) error
	MergeSpeeds(limits []SpeedLimit) error
}

type FreshShaper interface {
	ShapeFresh() error
}

type tunnelPeer struct {
	name, address string
}

func burstFor(kbps int64) int64 {
	value := kbps * 1000 / 8 / 100
	if value < 1600 {
		return 1600
	}
	return value
}

func validSpeedTarget(device, address string, kbps *int64) error {
	if !validDevice(device) || strings.HasPrefix(device, "apd") {
		return ErrInvalid
	}
	if kbps != nil && (*kbps < 0 || *kbps > 100000000) {
		return ErrInvalid
	}
	if !canonicalIPv4(address) {
		return ErrInvalid
	}
	ip := net.ParseIP(address).To4()
	if _, ok := vpnpool.HostIndex(address); ip[0] == 10 && ip[1] == 66 && ip[2] == 10 || !ok {
		return ErrInvalid
	}
	return nil
}

func addressOctet(address string) (uint64, bool) {
	index, ok := vpnpool.HostIndex(address)
	return uint64(index), ok
}

func classToken(address string) (string, bool) {
	index, ok := vpnpool.HostIndex(address)
	if !ok {
		return "", false
	}
	return strconv.FormatUint(uint64(index), 16), true
}

func parseStatusPeers(body string) ([]tunnelPeer, error) {
	columns := map[string]int{}
	var peers []tunnelPeer
	seenAddress := map[string]bool{}
	for _, line := range strings.Split(body, "\n") {
		fields := splitStatus(line)
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "HEADER" && len(fields) > 2 && fields[1] == "CLIENT_LIST" {
			columns = map[string]int{}
			for i, column := range fields[2:] {
				columns[column] = i
			}
			if _, ok := columns["Common Name"]; !ok {
				return nil, ErrDaemon
			}
			if _, ok := columns["Virtual Address"]; !ok {
				return nil, ErrDaemon
			}
			continue
		}
		if fields[0] != "CLIENT_LIST" {
			continue
		}
		if len(columns) == 0 {
			return nil, ErrDaemon
		}
		nameAt := columns["Common Name"]
		virtualAt := columns["Virtual Address"]
		need := nameAt
		if virtualAt > need {
			need = virtualAt
		}
		if len(fields) < need+2 {
			return nil, ErrDaemon
		}
		name := fields[1+nameAt]
		address := fields[1+virtualAt]
		if !command.ValidID(name) || address == "" {
			continue
		}
		if !canonicalIPv4(address) || seenAddress[address] {
			return nil, ErrDaemon
		}
		seenAddress[address] = true
		peers = append(peers, tunnelPeer{name: name, address: address})
	}
	if len(columns) == 0 && strings.Contains(body, "CLIENT_LIST,") {
		return nil, ErrDaemon
	}
	return peers, nil
}
