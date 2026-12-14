//go:build !linux

package sessioncount

func Published(string) int { return 0 }

func PublishedAll() map[string]int { return map[string]int{} }

func WriteAll() {}
