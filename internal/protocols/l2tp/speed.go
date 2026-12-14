package l2tp

import "strconv"

func speedCommands(iface string, kbps *int64) ([][]string, error) {
	if !pppIface(iface) {
		return nil, ErrInvalid
	}
	if kbps == nil {
		return [][]string{
			{"qdisc", "del", "dev", iface, "ingress"},
			{"qdisc", "del", "dev", iface, "root"},
		}, nil
	}
	if *kbps < 1 || *kbps > 100000000 {
		return nil, ErrInvalid
	}
	rate := strconv.FormatInt(*kbps, 10) + "kbit"
	burst := strconv.FormatInt(speedBurst(*kbps), 10)
	return [][]string{
		{"qdisc", "replace", "dev", iface, "root", "handle", "1:", "htb", "default", "1"},
		{"class", "replace", "dev", iface, "parent", "1:", "classid", "1:1", "htb", "rate", rate, "ceil", rate, "burst", burst, "cburst", burst},
		{"qdisc", "add", "dev", iface, "handle", "ffff:", "ingress"},
		{"filter", "replace", "dev", iface, "parent", "ffff:", "protocol", "ip", "prio", "1", "handle", "800::800", "u32", "match", "u32", "0", "0", "police", "rate", rate, "burst", burst, "drop"},
	}, nil
}

func speedBurst(kbps int64) int64 {
	value := kbps * 1000 / 8 / 100
	if value < 1600 {
		return 1600
	}
	return value
}
