package openvpn

import (
	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/wgpolicy"
)

const accessPolicyID = "11111111-1111-4111-8111-111111111111"
const accessMaxUnix int64 = 253402300799

type Limiter interface {
	EnforceLimit(name string, limit Limit) (accounting.Sample, bool, error)
}

type Limit struct {
	Volume                                                 *int64
	Connections                                            *int64
	Deadline, Now                                          int64
	OtherUpload, OtherDownload                             int64
	CutoffUpload, CutoffDownload, LateUpload, LateDownload *int64
}

func LimitClosed(limit Limit, upload, download int64) (bool, error) {
	if upload < 0 || download < 0 || limit.Now < 0 || limit.Now > accessMaxUnix || limit.Deadline < 0 || limit.Deadline > accessMaxUnix {
		return false, ErrInvalid
	}
	up, err := addUsage(upload, limit.OtherUpload)
	if err != nil {
		return false, err
	}
	down, err := addUsage(download, limit.OtherDownload)
	if err != nil {
		return false, err
	}
	if limit.CutoffUpload != nil || limit.CutoffDownload != nil || limit.LateUpload != nil || limit.LateDownload != nil {
		if limit.CutoffUpload == nil || limit.CutoffDownload == nil || limit.LateUpload == nil || limit.LateDownload == nil {
			return false, ErrInvalid
		}
		excludedUp, err := addUsage(*limit.CutoffUpload, *limit.LateUpload)
		if err != nil {
			return false, err
		}
		excludedDown, err := addUsage(*limit.CutoffDownload, *limit.LateDownload)
		if err != nil {
			return false, err
		}
		period, err := accounting.PeriodUsage(accounting.Credit{UploadBytes: up, DownloadBytes: down}, accounting.Credit{UploadBytes: excludedUp, DownloadBytes: excludedDown})
		if err != nil {
			return false, nil
		}
		up, down = period.UploadBytes, period.DownloadBytes
	}
	snapshot, err := wgpolicy.New(wgpolicy.Spec{
		Version: wgpolicy.Version, UserID: accessPolicyID, NodeID: accessPolicyID, ResourceID: accessPolicyID,
		Lifetime: accessPolicyID, MeterEpoch: accessPolicyID, Generation: 1, Revision: 1,
		VolumeBytes: limit.Volume, ConnectionMode: "unlimited", ExpiryMode: "none",
	})
	if err != nil {
		return false, ErrInvalid
	}
	reached, err := snapshot.QuotaReached(up, down)
	if err != nil {
		return false, ErrInvalid
	}
	if reached || limit.Deadline > 0 && limit.Now >= limit.Deadline {
		return true, nil
	}
	return false, nil
}

func projectLiveUsage(stored []usageRow, name string, live []usageRow) (int64, int64, error) {
	replaced := map[string]bool{}
	var totalUp, totalDown int64
	add := func(upload, download int64) error {
		var err error
		totalUp, err = addUsage(totalUp, upload)
		if err != nil {
			return err
		}
		totalDown, err = addUsage(totalDown, download)
		return err
	}
	for _, row := range stored {
		if row.name != name {
			continue
		}
		upload, download := row.upload, row.download
		for _, item := range live {
			if item.id != row.id {
				continue
			}
			if item.upload < row.upload || item.download < row.download {
				return 0, 0, ErrInvalid
			}
			upload, download = item.upload, item.download
			replaced[item.id] = true
		}
		if err := add(upload, download); err != nil {
			return 0, 0, err
		}
	}
	for _, item := range live {
		if replaced[item.id] {
			continue
		}
		if err := add(item.upload, item.download); err != nil {
			return 0, 0, err
		}
	}
	return totalUp, totalDown, nil
}

func projectUsage(rows []usageRow, name, id string, upload, download int64, live bool) (int64, int64, error) {
	var totalUp, totalDown int64
	seen := false
	for _, row := range rows {
		if row.name != name {
			continue
		}
		addUp, addDown := row.upload, row.download
		if live && row.id == id {
			if upload < row.upload || download < row.download {
				return 0, 0, ErrInvalid
			}
			seen = true
			addUp, addDown = upload, download
		}
		var err error
		totalUp, err = addUsage(totalUp, addUp)
		if err != nil {
			return 0, 0, err
		}
		totalDown, err = addUsage(totalDown, addDown)
		if err != nil {
			return 0, 0, err
		}
	}
	if live && !seen {
		var err error
		totalUp, err = addUsage(totalUp, upload)
		if err != nil {
			return 0, 0, err
		}
		totalDown, err = addUsage(totalDown, download)
		if err != nil {
			return 0, 0, err
		}
	}
	return totalUp, totalDown, nil
}
