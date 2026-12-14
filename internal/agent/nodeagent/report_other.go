//go:build !linux

package nodeagent

func collectReport(Config) reportBody {
	return reportBody{Live: []liveReport{}, Journal: map[string]journalReport{}}
}
