package panelsettings

import (
	"context"
	"errors"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"apadana.local/apadana/internal/domain/nodeendpoint"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrInvalid = errors.New("invalid panel settings")
	ErrFixed   = errors.New("installed listen address cannot be moved")
	ErrStorage = errors.New("panel settings unavailable")
)

type Values struct {
	Locale          string `json:"default_locale"`
	Calendar        string `json:"display_calendar"`
	Timezone        string `json:"display_timezone"`
	ServerAddress   string `json:"server_address"`
	UIPort          int    `json:"ui_port"`
	PathPrefix      string `json:"path_prefix"`
	DetectedAddress string `json:"detected_server_address"`
	SubPort         int    `json:"subscription_ui_port"`
	SubPath         string `json:"subscription_path_prefix"`
	SubAddress      string `json:"subscription_server_address"`
	SubReady        bool   `json:"-"`
	SubFailure      string `json:"-"`
	BrandName       string `json:"-"`
	BrandWelcome    string `json:"-"`
	BrandSupport    string `json:"-"`
	BrandChannel    string `json:"-"`
	AppsJSON        string `json:"-"`
	SubInherit      bool   `json:"-"`
	Logo            []byte `json:"-"`
	LogoRev         string `json:"-"`
	TgEnabled       bool   `json:"-"`
	TgChat          string `json:"-"`
	TgToken         string `json:"-"`
	TgNode          bool   `json:"-"`
	TgExpired       bool   `json:"-"`
	TgLogin         bool   `json:"-"`
	TgSystem        bool   `json:"-"`
	TgBackup        bool   `json:"-"`
	TgInterval      int    `json:"-"`
	ThemeJSON       string `json:"-"`
	SubThemeJSON    string `json:"-"`
}

type Store struct {
	sslOp       sync.Mutex
	mu          sync.Mutex
	values      Values
	pool        *pgxpool.Pool
	listen      int
	bind        func(int) (func(), func(), error)
	subBind     func(int) error
	pending     portPending
	sslEmail    string
	sslRows     []sslBinding
	sslNext     int64
	sslRoot     string
	issuer      func(string) error
	importer    func(string) error
	onSSL       func()
	renewAt     map[string]time.Time
	surfacePort func(reseller int64, surface string) int
	tgSend      func(token, chat, text string) error
}

type portPending struct {
	port   int
	commit func()
	cancel func()
	timer  *time.Timer
}

var pendingPortWait = 15 * time.Second

func (s *Store) SetBinder(fn func(int) (func(), func(), error)) {
	s.mu.Lock()
	s.bind = fn
	s.mu.Unlock()
}

func (s *Store) SetSubscriptionBinder(fn func(int) error) {
	s.mu.Lock()
	s.subBind = fn
	s.mu.Unlock()
}

func (s *Store) SetCertificateIssuer(fn func(string) error) {
	s.mu.Lock()
	s.issuer = fn
	s.mu.Unlock()
}

func (s *Store) SetSSLRoot(dir string) {
	s.mu.Lock()
	s.sslRoot = dir
	s.mu.Unlock()
}

func (s *Store) SetCertificateImporter(fn func(string) error) {
	s.mu.Lock()
	s.importer = fn
	s.mu.Unlock()
}

func (s *Store) SetSSLChanged(fn func()) {
	s.mu.Lock()
	s.onSSL = fn
	s.mu.Unlock()
}

func (s *Store) SetSurfacePort(fn func(int64, string) int) {
	s.mu.Lock()
	s.surfacePort = fn
	s.mu.Unlock()
}

func (s *Store) ListenPort() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if validUIPort(s.values.UIPort) {
		return s.values.UIPort
	}
	return s.listen
}

func (s *Store) PendingPort() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pending.port
}

func (s *Store) Prefix() string {
	prefix := s.Read().PathPrefix
	if prefix == "" {
		return ""
	}
	return "/" + prefix
}

func (s *Store) NoteActual(port int) {
	s.mu.Lock()
	if s.values.SubPort == s.values.UIPort {
		s.values.SubPort = port
	}
	s.values.UIPort = port
	s.listen = port
	s.mu.Unlock()
}

const DefaultSubscriptionPort = 2099

func Open(pool *pgxpool.Pool, listenPort int, detected string) (*Store, error) {
	return OpenWithPorts(pool, listenPort, DefaultSubscriptionPort, detected)
}

func OpenWithPorts(pool *pgxpool.Pool, listenPort, subPort int, detected string) (*Store, error) {
	if pool == nil || !validUIPort(listenPort) || !validUIPort(subPort) || subPort == listenPort {
		return nil, ErrInvalid
	}
	const seedPorts = `UPDATE panel_settings SET ui_port=$1, subscription_ui_port=$2
		WHERE id=1 AND ui_port=8443 AND subscription_ui_port=8443
		AND EXISTS (SELECT 1 FROM identity_bootstrap WHERE id=1 AND completed_at IS NULL)`
	if _, err := pool.Exec(context.Background(), seedPorts, listenPort, subPort); err != nil {
		return nil, ErrStorage
	}
	s := &Store{pool: pool, listen: listenPort, values: defaultValues(listenPort, detected)}
	if err := s.load(context.Background()); err != nil {
		return nil, err
	}
	if err := s.loadSSL(context.Background()); err != nil {
		return nil, err
	}
	return s, nil
}

func NewMemory(listenPort int) *Store {
	return &Store{listen: listenPort, values: defaultValues(listenPort, "")}
}

func defaultValues(listenPort int, detected string) Values {
	return Values{
		Locale: "en", Calendar: "jalali", Timezone: "asia_tehran", UIPort: listenPort,
		DetectedAddress: detected, SubPort: DefaultSubscriptionPort, SubPath: "sub", SubReady: false, AppsJSON: "{}", SubInherit: true,
		TgNode: true, TgExpired: true, TgLogin: true, TgSystem: true, TgInterval: 60,
	}
}

func (s *Store) Read() Values {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.values
}

func (s *Store) SetLocale(locale string) (Values, error) {
	locale = strings.ToLower(strings.TrimSpace(locale))
	if locale != "fa" && locale != "en" {
		return Values{}, ErrInvalid
	}
	return s.update(func(v *Values) { v.Locale = locale })
}

func (s *Store) SetDisplayTime(calendar, timezone string) (Values, error) {
	calendar = strings.ToLower(strings.TrimSpace(calendar))
	timezone = strings.ToLower(strings.TrimSpace(timezone))
	if calendar != "jalali" && calendar != "gregorian" {
		return Values{}, ErrInvalid
	}
	if timezone != "asia_tehran" && timezone != "utc" {
		return Values{}, ErrInvalid
	}
	return s.update(func(v *Values) {
		v.Calendar = calendar
		v.Timezone = timezone
	})
}

func (s *Store) SetServerAddress(address string) (Values, error) {
	address = strings.TrimSpace(address)
	if !validServerAddress(address) {
		return Values{}, ErrInvalid
	}
	return s.update(func(v *Values) { v.ServerAddress = address })
}

func PortUnavailable(port int, reason string) error {
	return detail(ErrFixed, "TCP port "+strconv.Itoa(port)+" "+reason)
}

func portInUse(port int) error { return PortUnavailable(port, "is already in use") }

func (s *Store) SetPort(port int) (Values, error) {
	if port == nodeendpoint.Port {
		return Values{}, PortUnavailable(port, "is reserved for the node API")
	}
	if !validUIPort(port) || reservedServicePort(port) {
		return Values{}, PortUnavailable(port, "is not available for a browser service")
	}
	if s.portRejected(port) {
		return Values{}, PortUnavailable(port, "is already assigned to the main panel or subscription")
	}
	s.mu.Lock()
	current := s.values.UIPort
	bind := s.bind
	s.mu.Unlock()
	if port == current {
		return s.Read(), nil
	}
	if bind == nil {
		return Values{}, portInUse(port)
	}
	commit, cancel, err := bind(port)
	if err != nil || commit == nil || cancel == nil {
		if cancel != nil {
			cancel()
		}
		if errors.Is(err, ErrFixed) {
			return Values{}, err
		}
		return Values{}, portInUse(port)
	}
	s.armPending(port, commit, cancel)
	return s.Read(), nil
}

func reservedServicePort(port int) bool {
	switch port {
	case 41194, 51820, 51821, 41143, 1701, 500, 4500:
		return true
	}
	return false
}

func ValidDedicatedSubscriptionPort(port, panel, wireguard int) bool {
	return validUIPort(port) && !reservedServicePort(port) && port != panel && port != wireguard
}

func (s *Store) portRejected(port int) bool {
	if !validUIPort(port) || reservedServicePort(port) {
		return true
	}
	current := s.Read()
	return port != current.UIPort && port == current.SubPort
}

func (s *Store) armPending(port int, commit, cancel func()) {
	s.mu.Lock()
	previous := s.pending
	s.pending = portPending{port: port, commit: commit, cancel: cancel}
	s.pending.timer = time.AfterFunc(pendingPortWait, func() { s.CancelPending(port) })
	s.mu.Unlock()
	if previous.timer != nil {
		previous.timer.Stop()
	}
	if previous.cancel != nil {
		previous.cancel()
	}
}

func (s *Store) CommitPort(port int) error {
	s.mu.Lock()
	if s.pending.port != port || s.pending.commit == nil {
		s.mu.Unlock()
		return portInUse(port)
	}
	commit := s.pending.commit
	cancel := s.pending.cancel
	if s.pending.timer != nil {
		s.pending.timer.Stop()
	}
	s.pending = portPending{}
	_, err := s.updateLocked(func(v *Values) {
		if v.SubPort == v.UIPort {
			v.SubPort = port
		}
		v.UIPort = port
	})
	s.mu.Unlock()
	if err != nil {
		if cancel != nil {
			cancel()
		}
		return err
	}
	commit()
	return nil
}

func (s *Store) CancelPending(port int) {
	s.mu.Lock()
	if s.pending.port != port {
		s.mu.Unlock()
		return
	}
	cancel := s.pending.cancel
	if s.pending.timer != nil {
		s.pending.timer.Stop()
	}
	s.pending = portPending{}
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (s *Store) SetPath(prefix string) (Values, error) {
	prefix = strings.ToLower(strings.Trim(strings.TrimSpace(prefix), "/"))
	if prefix != "" && (!prefixPattern.MatchString(prefix) || reservedPrefix(prefix) || prefix == s.Read().SubPath) {
		return Values{}, ErrInvalid
	}
	return s.update(func(v *Values) { v.PathPrefix = prefix })
}

func (s *Store) update(fn func(*Values)) (Values, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.updateLocked(fn)
}

func (s *Store) updateLocked(fn func(*Values)) (Values, error) {
	next := s.values
	fn(&next)
	if s.pool != nil {
		if err := s.save(context.Background(), next); err != nil {
			return Values{}, err
		}
	}
	s.values = next
	return next, nil
}

func (s *Store) load(ctx context.Context) error {
	var v Values
	err := s.pool.QueryRow(ctx, `SELECT default_locale, display_calendar, display_timezone, server_address, ui_port, path_prefix, subscription_ui_port, subscription_path_prefix, subscription_server_address, sub_name, sub_welcome, sub_support, sub_channel, sub_apps, sub_inherit, COALESCE(sub_logo, ''::bytea), sub_logo_rev, telegram_enabled, telegram_chat_id, telegram_bot_token, telegram_notify_node_offline, telegram_notify_user_expired, telegram_notify_login, telegram_notify_system, telegram_backup_enabled, telegram_backup_interval_minutes, theme_json, sub_theme_json FROM panel_settings WHERE id=1`).Scan(
		&v.Locale, &v.Calendar, &v.Timezone, &v.ServerAddress, &v.UIPort, &v.PathPrefix,
		&v.SubPort, &v.SubPath, &v.SubAddress, &v.BrandName, &v.BrandWelcome, &v.BrandSupport, &v.BrandChannel, &v.AppsJSON, &v.SubInherit, &v.Logo, &v.LogoRev,
		&v.TgEnabled, &v.TgChat, &v.TgToken, &v.TgNode, &v.TgExpired, &v.TgLogin, &v.TgSystem, &v.TgBackup, &v.TgInterval, &v.ThemeJSON, &v.SubThemeJSON,
	)
	if err != nil {
		return ErrStorage
	}
	if !validUIPort(v.UIPort) {
		v.UIPort = s.listen
	}
	if !validUIPort(v.SubPort) {
		v.SubPort = v.UIPort
	}
	if v.SubPath == "" {
		v.SubPath = "sub"
	}
	if v.AppsJSON == "" {
		v.AppsJSON = "{}"
	}
	if len(v.Logo) == 0 {
		v.Logo = nil
		v.LogoRev = ""
	}
	v.SubReady = v.SubPort == v.UIPort || v.SubPort == s.listen
	v.DetectedAddress = s.values.DetectedAddress
	s.mu.Lock()
	s.values = v
	s.mu.Unlock()
	return nil
}

func (s *Store) save(ctx context.Context, v Values) error {
	tag, err := s.pool.Exec(ctx, `UPDATE panel_settings SET default_locale=$1, display_calendar=$2, display_timezone=$3, server_address=$4, ui_port=$5, path_prefix=$6, subscription_ui_port=$7, subscription_path_prefix=$8, subscription_server_address=$9, sub_name=$10, sub_welcome=$11, sub_support=$12, sub_channel=$13, sub_apps=$14, sub_inherit=$15, sub_logo=$16, sub_logo_rev=$17, telegram_enabled=$18, telegram_chat_id=$19, telegram_bot_token=$20, telegram_notify_node_offline=$21, telegram_notify_user_expired=$22, telegram_notify_login=$23, telegram_notify_system=$24, telegram_backup_enabled=$25, telegram_backup_interval_minutes=$26, theme_json=$27, sub_theme_json=$28 WHERE id=1`,
		v.Locale, v.Calendar, v.Timezone, v.ServerAddress, v.UIPort, v.PathPrefix,
		v.SubPort, v.SubPath, v.SubAddress, v.BrandName, v.BrandWelcome, v.BrandSupport, v.BrandChannel, v.AppsJSON, v.SubInherit, v.Logo, v.LogoRev,
		v.TgEnabled, v.TgChat, v.TgToken, v.TgNode, v.TgExpired, v.TgLogin, v.TgSystem, v.TgBackup, v.TgInterval, v.ThemeJSON, v.SubThemeJSON)
	if err != nil || tag.RowsAffected() != 1 {
		return ErrStorage
	}
	return nil
}

var hostName = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*$`)
var prefixPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{2,31}$`)

func reservedPrefix(prefix string) bool {
	switch prefix {
	case "api", "sub", "login", "setup", "dashboard", "users", "sessions", "nodes", "traffic", "audit", "settings", "logs", "resellers", "api-docs", "api-keys", "_next", "favicon", "static":
		return true
	}
	return false
}

func validServerAddress(value string) bool {
	if value == "" || len(value) > 255 {
		return value == ""
	}
	if ip := net.ParseIP(value); ip != nil && ip.To4() != nil {
		return true
	}
	return hostName.MatchString(value)
}

func validUIPort(port int) bool {
	if port < 1024 || port > 65535 {
		return false
	}
	switch port {
	case nodeendpoint.Port, 8090, 3306, 6379, 53:
		return false
	}
	return !browserBlocked(port)
}

func browserBlocked(port int) bool {
	switch port {
	case 1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79, 87, 95, 101, 102,
		103, 104, 109, 110, 111, 113, 115, 117, 119, 123, 135, 137, 139, 143, 161, 179, 389, 427, 465,
		512, 513, 514, 515, 526, 530, 531, 532, 540, 548, 554, 556, 563, 587, 601, 636, 989, 990, 993,
		995, 1719, 1720, 1723, 2049, 3659, 4045, 5060, 5061, 6000, 6566, 6665, 6666, 6667, 6668, 6669,
		6697, 10080:
		return true
	}
	return false
}
