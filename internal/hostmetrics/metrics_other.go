//go:build !linux

package hostmetrics

type Snapshot struct {
	CPUPercent       float64 `json:"cpu_percent"`
	MemoryPercent    float64 `json:"memory_percent"`
	DiskPercent      float64 `json:"disk_percent"`
	LoadAverage      float64 `json:"load_average"`
	UptimeSeconds    float64 `json:"uptime_seconds"`
	CPUCores         int     `json:"cpu_cores"`
	MemoryTotalBytes int64   `json:"memory_total_bytes"`
	MemoryUsedBytes  int64   `json:"memory_used_bytes"`
	MemoryAvailBytes int64   `json:"memory_available_bytes"`
	DiskTotalBytes   int64   `json:"disk_total_bytes"`
	DiskUsedBytes    int64   `json:"disk_used_bytes"`
	SwapTotalBytes   int64   `json:"swap_total_bytes"`
	SwapUsedBytes    int64   `json:"swap_used_bytes"`
	SwapPercent      float64 `json:"swap_percent"`
}

type Service struct {
	ID     string `json:"id"`
	Unit   string `json:"unit"`
	Status string `json:"status"`
}

func Collect() Snapshot { return Snapshot{CPUCores: 1} }
