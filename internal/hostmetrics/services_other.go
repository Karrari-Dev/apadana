//go:build !linux

package hostmetrics

func PanelServices() []Service { return nil }
