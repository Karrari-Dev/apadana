package sslhost

type Stage string

const (
	StageQueued         Stage = "queued"
	StagePrepare        Stage = "prepare"
	StageListener       Stage = "listener"
	StageDNS            Stage = "dns"
	StageReachability   Stage = "reachability"
	StageCertbot        Stage = "certbot"
	StagePackageIndex   Stage = "package_index"
	StagePackageInstall Stage = "package_install"
	StageACME           Stage = "acme"
	StageValidate       Stage = "validate"
	StageActivate       Stage = "activate"
)

func validStage(stage Stage) bool {
	switch stage {
	case StageQueued, StagePrepare, StageListener, StageDNS, StageReachability, StageCertbot, StagePackageIndex, StagePackageInstall, StageACME, StageValidate, StageActivate:
		return true
	default:
		return false
	}
}

func ErrorCode(detail string) string {
	switch PublicError(detail) {
	case IssueHelper:
		return "helper_unavailable"
	case issuePrepare:
		return "prepare_storage"
	case issueRateLimit:
		return "rate_limited"
	case issueDNS:
		return "dns_lookup"
	case issuePortBusy:
		return "port_busy"
	case issuePortReach, issuePortPublic:
		return "port_unreachable"
	case issueTimeout:
		return "request_timeout"
	case issueAPTUpdate:
		return "apt_update"
	case issueAPTInstall:
		return "apt_install"
	case issueCertFiles:
		return "certificate_files"
	case IssueCertPair:
		return "certificate_pair"
	case issueCertHost:
		return "certificate_hostname"
	case issueCertDates:
		return "certificate_dates"
	case issueCAA:
		return "acme_caa"
	case issueOutbound:
		return "acme_connection"
	case issueSave:
		return "certificate_save"
	default:
		return "acme_validation"
	}
}

func ErrorStage(detail string) Stage {
	switch ErrorCode(detail) {
	case "helper_unavailable":
		return StageQueued
	case "prepare_storage":
		return StagePrepare
	case "dns_lookup":
		return StageDNS
	case "port_busy":
		return StageListener
	case "port_unreachable":
		return StageReachability
	case "apt_update":
		return StagePackageIndex
	case "apt_install":
		return StagePackageInstall
	case "certificate_files", "certificate_pair", "certificate_hostname", "certificate_dates":
		return StageValidate
	case "certificate_save":
		return StageActivate
	default:
		return StageACME
	}
}
