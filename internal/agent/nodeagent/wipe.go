package nodeagent

func nodeWipeCommands() [][]string {
	return [][]string{
		{"ip", "link", "del", "apnode0"},
		{"ip", "link", "del", "apnodeov0"},
		{"ip", "link", "del", "apnodeov1"},
		{"ip", "link", "del", "apnodecs0"},
		{"nft", "delete", "table", "inet", "apadana_node"},
	}
}

func nodeWipeFiles() []string {
	return []string{
		"/etc/sysctl.d/99-apadana-node.conf",
		nodeStrokePath,
		configPath,
		"/opt/apadana/bin/apadana-agent",
		"/root/apadana-agent",
	}
}
