package httpapi

import (
	"context"
	"net/http"

	"apadana.local/apadana/internal/panel/identity"
	"apadana.local/apadana/internal/panel/panellog"
)

var WriteAudit func(context.Context, panellog.Audit)
var WriteEvent func(context.Context, panellog.Event)
var OnLoginFail func(username, ip, reason string)
var OnLoginLock func(username, ip string, seconds int64)
var OnLoginOK func(username, ip string)
var OnLoginWrong func(username, host, ip string)

func noteAudit(r *http.Request, admin identity.Admin, action, targetType, targetID string) {
	noteAuditMeta(r, admin, action, targetType, targetID, nil)
}

func noteAuditMeta(r *http.Request, admin identity.Admin, action, targetType, targetID string, meta map[string]any) {
	if WriteAudit == nil || r == nil {
		return
	}
	ip := ""
	if addr, err := requestIP(r); err == nil {
		ip = addr.String()
	}
	agent := r.UserAgent()
	if len(agent) > 512 {
		agent = agent[:512]
	}
	WriteAudit(r.Context(), panellog.Audit{Actor: admin.ID, Action: action, TargetType: targetType, Target: targetID, IP: ip, Agent: agent, Meta: meta})
}

func auditGuest(r *http.Request, action, target string, meta map[string]any) {
	if WriteAudit == nil || r == nil {
		return
	}
	ip := ""
	if addr, err := requestIP(r); err == nil {
		ip = addr.String()
	}
	agent := r.UserAgent()
	if len(agent) > 512 {
		agent = agent[:512]
	}
	WriteAudit(r.Context(), panellog.Audit{Action: action, TargetType: "admin", Target: target, IP: ip, Agent: agent, Meta: meta})
}
