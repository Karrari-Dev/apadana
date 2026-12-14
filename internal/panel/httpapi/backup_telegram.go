package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"apadana.local/apadana/internal/panel/backup"
	"apadana.local/apadana/internal/panel/panellog"
	"apadana.local/apadana/internal/panel/panelsettings"
	"github.com/jackc/pgx/v5"
)

const telegramDeliveryKey = "telegram_backup_delivery"

var telegramBackupRunning atomic.Bool

type telegramDelivery struct {
	Slot  string `json:"slot"`
	Phase string `json:"phase"`
}

func DeliverScheduledBackup(h http.Handler, logs *panellog.Store, settings *panelsettings.Store) {
	handler, ok := h.(*backupHandler)
	if !ok || logs == nil || settings == nil || !telegramBackupRunning.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer telegramBackupRunning.Store(false)
		handler.deliverScheduled(logs, settings)
	}()
}

func (h *backupHandler) deliverScheduled(logs *panellog.Store, settings *panelsettings.Store) {
	values := settings.Read()
	if !values.TgBackup || values.TgToken == "" || values.TgChat == "" || !panellog.AllowedBackupInterval(values.TgInterval) {
		return
	}
	now := time.Now().UTC()
	slot := panellog.LatestBackupSlot(now, values.TgInterval)
	ctx, cancel := context.WithTimeout(h.root, 20*time.Second)
	defer cancel()
	if h.deliveryBlocks(ctx, logs, slot) {
		return
	}
	_ = backup.FailStale(ctx, h.pool, time.Now().Add(-12*time.Minute))
	busy, err := backup.Busy(ctx, h.pool)
	if err != nil || busy {
		return
	}
	var owner int64
	err = h.pool.QueryRow(ctx, `SELECT id FROM identity_admins WHERE enabled AND role='admin' ORDER BY id LIMIT 1`).Scan(&owner)
	if err != nil {
		return
	}
	id, err := backup.NewID()
	if err != nil || backup.Insert(ctx, h.pool, id, owner, "create", id) != nil {
		return
	}
	h.run(id, owner, "create", id, "stored")
	done, stop := context.WithTimeout(h.root, 20*time.Second)
	defer stop()
	var status string
	if h.pool.QueryRow(done, `SELECT status FROM panel_backup_jobs WHERE id=$1::uuid`, id).Scan(&status) != nil || status != "completed" {
		h.rememberDelivery(done, logs, slot, "failed")
		_ = logs.OpenError(done, panellog.Problem{Key: "backup", Source: "panel", Message: "Scheduled panel backup failed"})
		_ = panelsettings.PostMessage(values.TgToken, values.TgChat, panelsettings.FormatAlert(values.BrandName, values.Timezone, "critical", "panel_backup", "Scheduled panel backup failed", "Backup ID: "+id))
		return
	}
	path := filepath.Join(backup.OutputDir(h.runtime), id+".tar.gz")
	info, err := os.Stat(path)
	if err != nil {
		h.rememberDelivery(done, logs, slot, "failed")
		return
	}
	if info.Size() > 48*1024*1024 {
		h.rememberDelivery(done, logs, slot, "too_large")
		mb := info.Size() / (1024 * 1024)
		if mb < 1 {
			mb = 1
		}
		_ = panelsettings.PostMessage(values.TgToken, values.TgChat, panelsettings.FormatAlert(values.BrandName, values.Timezone, "critical", "panel_backup", "Backup created but too large for Telegram", "Backup ID: "+id+"\nSize: "+strconvKB(mb)+" MB (Telegram limit is 50 MB)"))
		return
	}
	if !h.rememberDelivery(done, logs, slot, "attempted") {
		return
	}
	caption := panelsettings.FormatAlert(values.BrandName, values.Timezone, "info", "panel_backup", "Panel backup", "Backup ID: "+id+"\nSize: "+kb(info.Size()))
	if panelsettings.PostDocument(values.TgToken, values.TgChat, path, caption) != nil {
		_ = logs.OpenError(done, panellog.Problem{Key: "backup", Source: "panel", Message: "Scheduled panel backup delivery was not confirmed"})
		_ = panelsettings.PostMessage(values.TgToken, values.TgChat, panelsettings.FormatAlert(values.BrandName, values.Timezone, "critical", "panel_backup", "Panel backup delivery unconfirmed", "Backup ID: "+id))
		return
	}
	h.rememberDelivery(done, logs, slot, "sent")
	_ = logs.ClearError(done, "backup")
	_ = logs.MarkBackupRun(done, slot)
	if WriteAudit != nil {
		WriteAudit(done, panellog.Audit{Actor: owner, Action: "backup.create", TargetType: "system", Target: id, Meta: map[string]any{"scheduled": true}})
	}
}

func (h *backupHandler) deliveryBlocks(ctx context.Context, logs *panellog.Store, slot time.Time) bool {
	raw, err := logs.State(ctx, telegramDeliveryKey)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return true
	}
	if raw != "" {
		var stored telegramDelivery
		if json.Unmarshal([]byte(raw), &stored) != nil {
			return true
		}
		prior, parseErr := time.Parse(time.RFC3339, stored.Slot)
		if parseErr != nil || (stored.Phase != "attempted" && stored.Phase != "sent" && stored.Phase != "too_large" && stored.Phase != "failed") {
			return true
		}
		if !prior.Before(slot) {
			return true
		}
	}
	last, ok, err := logs.LastBackupRun(ctx)
	return err != nil || ok && !last.Before(slot)
}

func (h *backupHandler) rememberDelivery(ctx context.Context, logs *panellog.Store, slot time.Time, phase string) bool {
	body, err := json.Marshal(telegramDelivery{Slot: slot.UTC().Format(time.RFC3339), Phase: phase})
	return err == nil && logs.SetState(ctx, telegramDeliveryKey, string(body)) == nil
}

func kb(size int64) string {
	n := size / 1024
	if n < 1 {
		n = 1
	}
	return strconvKB(n) + " KB"
}

func strconvKB(n int64) string {
	if n == 0 {
		return "0"
	}
	var digits [20]byte
	i := len(digits)
	for n > 0 {
		i--
		digits[i] = byte('0' + n%10)
		n /= 10
	}
	return string(digits[i:])
}
