package panelsettings

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

type TelegramUpdate struct {
	Enabled  *bool
	ChatID   *string
	Token    *string
	Node     *bool
	Expired  *bool
	Login    *bool
	System   *bool
	Backup   *bool
	Interval *int
}

func (s *Store) SetTelegramSender(fn func(token, chat, text string) error) {
	s.mu.Lock()
	s.tgSend = fn
	s.mu.Unlock()
}

func (s *Store) Telegram() map[string]any {
	v := s.Read()
	hint := ""
	if v.TgToken != "" {
		if len(v.TgToken) >= 4 {
			hint = v.TgToken[len(v.TgToken)-4:]
		} else {
			hint = "****"
		}
	}
	return map[string]any{
		"enabled": v.TgEnabled, "chat_id": v.TgChat,
		"notify_node_offline": v.TgNode, "notify_user_expired": v.TgExpired,
		"notify_login": v.TgLogin, "notify_system": v.TgSystem,
		"backup_enabled": v.TgBackup, "backup_interval_minutes": v.TgInterval,
		"backup_next_run_hint": nextBackupHint(time.Now().UTC(), v.TgInterval),
		"configured":           v.TgToken != "", "token_hint": hint,
	}
}

func (s *Store) UpdateTelegram(in TelegramUpdate) (map[string]any, error) {
	current := s.Read()
	next := current
	if in.Enabled != nil {
		next.TgEnabled = *in.Enabled
	}
	if in.ChatID != nil {
		chat, err := telegramChat(*in.ChatID)
		if err != nil {
			return nil, err
		}
		next.TgChat = chat
	}
	if in.Token != nil {
		token, err := telegramToken(*in.Token)
		if err != nil {
			return nil, err
		}
		next.TgToken = token
	}
	if in.Node != nil {
		next.TgNode = *in.Node
	}
	if in.Expired != nil {
		next.TgExpired = *in.Expired
	}
	if in.Login != nil {
		next.TgLogin = *in.Login
	}
	if in.System != nil {
		next.TgSystem = *in.System
	}
	if in.Backup != nil {
		next.TgBackup = *in.Backup
	}
	if in.Interval != nil {
		if !telegramInterval(*in.Interval) {
			return nil, detail(ErrInvalid, "backup interval must be one of: 30, 60, 120, 360, 720, 1440 minutes")
		}
		next.TgInterval = *in.Interval
	}
	if _, err := s.update(func(v *Values) {
		v.TgEnabled, v.TgChat, v.TgToken = next.TgEnabled, next.TgChat, next.TgToken
		v.TgNode, v.TgExpired, v.TgLogin, v.TgSystem = next.TgNode, next.TgExpired, next.TgLogin, next.TgSystem
		v.TgBackup, v.TgInterval = next.TgBackup, next.TgInterval
	}); err != nil {
		return nil, err
	}
	return s.Telegram(), nil
}

func (s *Store) TestTelegram() error {
	v := s.Read()
	if !v.TgEnabled || v.TgToken == "" || v.TgChat == "" {
		return detail(ErrInvalid, "telegram test failed — check bot token and chat id")
	}
	s.mu.Lock()
	send := s.tgSend
	s.mu.Unlock()
	if send == nil {
		send = postTelegram
	}
	brand := strings.TrimSpace(v.BrandName)
	if brand == "" {
		brand = "Apadana"
	}
	if err := send(v.TgToken, v.TgChat, FormatAlert(brand, v.Timezone, "info", "test", "Telegram notifications are working", "Panel: "+brand)); err != nil {
		return detail(ErrInvalid, "telegram test failed — check bot token and chat id")
	}
	return nil
}

func telegramChat(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if len(value) > 64 || !telegramChatPattern.MatchString(value) {
		return "", detail(ErrInvalid, "enter a numeric chat id")
	}
	return value, nil
}

func telegramToken(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if len(value) > 256 || !telegramTokenPattern.MatchString(value) {
		return "", detail(ErrInvalid, "enter a bot token")
	}
	return value, nil
}

func telegramInterval(value int) bool {
	switch value {
	case 30, 60, 120, 360, 720, 1440:
		return true
	default:
		return false
	}
}

func nextBackupHint(now time.Time, interval int) string {
	if !telegramInterval(interval) {
		interval = 60
	}
	now = now.UTC().Truncate(time.Minute)
	minutes := now.Hour()*60 + now.Minute()
	if minutes%interval != 0 {
		minutes = ((minutes / interval) + 1) * interval
	}
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	if minutes >= 24*60 {
		day = day.Add(24 * time.Hour)
		minutes -= 24 * 60
	}
	slot := day.Add(time.Duration(minutes) * time.Minute)
	return slot.Format("2006-01-02 15:04") + " UTC"
}

var (
	telegramChatPattern  = regexp.MustCompile(`^-?[0-9]{1,20}$`)
	telegramTokenPattern = regexp.MustCompile(`^[0-9]{5,15}:[A-Za-z0-9_-]{20,200}$`)
	errTelegram          = errors.New("telegram rejected the message")
	telegramAPI          = "https://api.telegram.org"
)

func SetTelegramAPI(base string) {
	if base == "" {
		telegramAPI = "https://api.telegram.org"
		return
	}
	telegramAPI = strings.TrimRight(base, "/")
}

func PostMessage(token, chat, text string) error {
	return noteTelegram("message", token, postTelegram(token, chat, text))
}

func PostDocument(token, chat, path, caption string) error {
	return noteTelegram("document", token, postDocument(token, chat, path, caption))
}

var telegramFailure struct {
	sync.Mutex
	last string
}

func noteTelegram(kind, token string, err error) error {
	telegramFailure.Lock()
	defer telegramFailure.Unlock()
	if err == nil {
		if telegramFailure.last != "" {
			log.Printf("telegram %s delivered again; previous failure: %s", kind, telegramFailure.last)
			telegramFailure.last = ""
		}
		return nil
	}
	reason := telegramReason(token, err)
	if reason != telegramFailure.last {
		log.Printf("telegram %s not delivered: %s", kind, reason)
		telegramFailure.last = reason
	}
	return err
}

func telegramReason(token string, err error) string {
	var link *url.Error
	if errors.As(err, &link) {
		err = link.Err
	}
	reason := err.Error()
	if token != "" {
		reason = strings.ReplaceAll(reason, token, "<token>")
	}
	if len(reason) > 300 {
		reason = reason[:300]
	}
	return reason
}

func telegramRejected(status int, raw []byte) error {
	var answer struct {
		Description string `json:"description"`
	}
	_ = json.Unmarshal(raw, &answer)
	detail := strings.TrimSpace(answer.Description)
	if len(detail) > 200 {
		detail = detail[:200]
	}
	if detail == "" {
		return fmt.Errorf("%w (HTTP %d)", errTelegram, status)
	}
	return fmt.Errorf("%w (HTTP %d: %s)", errTelegram, status, detail)
}

func postDocument(token, chat, path, caption string) error {
	if token == "" || chat == "" || path == "" {
		return errTelegram
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.Size() < 1 || info.Size() > 48*1024*1024 {
		return errTelegram
	}
	if len(caption) > 1024 {
		caption = caption[:1024]
	}
	body := &bytes.Buffer{}
	form := multipart.NewWriter(body)
	_ = form.WriteField("chat_id", chat)
	if caption != "" {
		_ = form.WriteField("caption", caption)
	}
	part, err := form.CreateFormFile("document", filepath.Base(path))
	if err != nil {
		return err
	}
	if _, err = io.Copy(part, file); err != nil {
		return err
	}
	if err = form.Close(); err != nil {
		return err
	}
	request, err := http.NewRequest(http.MethodPost, "https://api.telegram.org/bot"+token+"/sendDocument", body)
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", form.FormDataContentType())
	client := &http.Client{Timeout: 120 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
	if response.StatusCode != 200 || !bytes.Contains(raw, []byte(`"ok":true`)) {
		return telegramRejected(response.StatusCode, raw)
	}
	return nil
}

func postTelegram(token, chat, text string) error {
	body, err := json.Marshal(map[string]string{"chat_id": chat, "text": text})
	if err != nil {
		return err
	}
	request, err := http.NewRequest(http.MethodPost, telegramAPI+"/bot"+token+"/sendMessage", bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 8 * time.Second}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
	if response.StatusCode != 200 || !bytes.Contains(raw, []byte(`"ok":true`)) {
		return telegramRejected(response.StatusCode, raw)
	}
	return nil
}
