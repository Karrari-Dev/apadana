//go:build linux

package hostmetrics

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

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

var (
	cpuMu    sync.Mutex
	prevIdle uint64
	prevTot  uint64
	havePrev bool
	lastCPU  float64
)

func Collect() Snapshot {
	mem := meminfo()
	total := mem["MemTotal"]
	free := mem["MemFree"]
	buffers := mem["Buffers"]
	cached := mem["Cached"]
	reclaim := mem["SReclaimable"]
	used := total - free - buffers - cached - reclaim
	if used < 0 {
		used = 0
	}
	avail := mem["MemAvailable"]
	if avail <= 0 {
		avail = free + buffers + cached
	}
	swapTotal := mem["SwapTotal"]
	swapFree := mem["SwapFree"]
	swapUsed := swapTotal - swapFree
	if swapUsed < 0 {
		swapUsed = 0
	}
	diskTotal, diskUsed, diskPercent := disk("/")
	load := loadAverage()
	cores := runtime.NumCPU()
	return Snapshot{
		CPUPercent: cpuPercent(load, cores), MemoryPercent: percent(used, total), DiskPercent: diskPercent,
		LoadAverage: load, UptimeSeconds: uptime(), CPUCores: cores,
		MemoryTotalBytes: total, MemoryUsedBytes: used, MemoryAvailBytes: avail,
		DiskTotalBytes: diskTotal, DiskUsedBytes: diskUsed,
		SwapTotalBytes: swapTotal, SwapUsedBytes: swapUsed, SwapPercent: percent(swapUsed, swapTotal),
	}
}

func cpuPercent(load float64, cores int) float64 {
	idle, total, ok := procStat()
	cpuMu.Lock()
	defer cpuMu.Unlock()
	if !ok {
		return lastCPU
	}
	if !havePrev || total <= prevTot || idle < prevIdle {
		havePrev = true
		prevIdle, prevTot = idle, total
		if cores < 1 {
			cores = 1
		}
		lastCPU = load / float64(cores) * 100
		if lastCPU > 100 {
			lastCPU = 100
		}
		if lastCPU < 0 {
			lastCPU = 0
		}
		return lastCPU
	}
	dTotal := total - prevTot
	dIdle := idle - prevIdle
	prevIdle, prevTot = idle, total
	if dTotal == 0 {
		return lastCPU
	}
	value := (1 - float64(dIdle)/float64(dTotal)) * 100
	if value < 0 {
		value = 0
	}
	if value > 100 {
		value = 100
	}
	lastCPU = value
	return value
}

func procStat() (uint64, uint64, bool) {
	body, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	line, _, _ := strings.Cut(string(body), "\n")
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, 0, false
	}
	var total, idle uint64
	for i := 1; i < len(fields); i++ {
		n, err := strconv.ParseUint(fields[i], 10, 64)
		if err != nil {
			return 0, 0, false
		}
		total += n
		if i == 4 || i == 5 {
			idle += n
		}
	}
	return idle, total, true
}

func meminfo() map[string]int64 {
	out := map[string]int64{}
	body, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(body), "\n") {
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		n, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			continue
		}
		out[name] = n * 1024
	}
	return out
}

func disk(path string) (int64, int64, float64) {
	var stat syscall.Statfs_t
	if syscall.Statfs(path, &stat) != nil || stat.Blocks == 0 {
		return 0, 0, 0
	}
	total := int64(stat.Blocks) * int64(stat.Bsize)
	used := total - int64(stat.Bfree)*int64(stat.Bsize)
	if used < 0 {
		used = 0
	}
	return total, used, percent(used, total)
}

func loadAverage() float64 {
	body, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(body))
	if len(fields) == 0 {
		return 0
	}
	n, _ := strconv.ParseFloat(fields[0], 64)
	return n
}

func uptime() float64 {
	body, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(body))
	if len(fields) == 0 {
		return 0
	}
	n, _ := strconv.ParseFloat(fields[0], 64)
	if n < 0 {
		return 0
	}
	return n
}

func percent(used, total int64) float64 {
	if total <= 0 || used <= 0 {
		return 0
	}
	value := float64(used) / float64(total) * 100
	if value > 100 {
		return 100
	}
	return value
}
