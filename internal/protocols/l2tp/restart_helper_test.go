package l2tp

func restartPanel() {
	parsedUsage.mu.Lock()
	parsedUsage.ok, parsedUsage.rows = false, nil
	parsedUsage.mu.Unlock()
}
