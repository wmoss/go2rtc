package wyze

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AlexxIT/go2rtc/internal/api"
	"github.com/AlexxIT/go2rtc/internal/app"
	"github.com/AlexxIT/go2rtc/internal/streams"
	"github.com/AlexxIT/go2rtc/pkg/core"
	"github.com/AlexxIT/go2rtc/pkg/gwell"
	"github.com/AlexxIT/go2rtc/pkg/wyze"
	"github.com/rs/zerolog"
)

type AccountConfig struct {
	APIKey   string `yaml:"api_key"`
	APIID    string `yaml:"api_id"`
	Password string `yaml:"password"`
}

var accounts map[string]AccountConfig

var log zerolog.Logger

func Init() {
	var v struct {
		Cfg map[string]AccountConfig `yaml:"wyze"`
	}
	app.LoadConfig(&v)

	accounts = v.Cfg

	log = app.GetLogger("wyze")

	gwell.DebugLog = func(msg string) {
		log.Debug().Msg(msg)
	}

	streams.HandleFunc("wyze", func(rawURL string) (core.Producer, error) {
		log.Debug().Msgf("wyze: dial %s", rawURL)
		return dialProducer(rawURL)
	})

	api.HandleFunc("api/wyze", apiWyze)
}

var cloudCache sync.Map // email -> *wyze.Cloud (login once per account)
var cloudMu sync.Mutex

func getCloud(email string) (*wyze.Cloud, error) {
	cfg, ok := accounts[email]
	if !ok {
		return nil, fmt.Errorf("wyze: account not found: %s", email)
	}

	if cfg.APIKey == "" || cfg.APIID == "" {
		return nil, fmt.Errorf("wyze: api_key and api_id required for account: %s", email)
	}

	if v, ok := cloudCache.Load(email); ok {
		return v.(*wyze.Cloud), nil
	}

	cloudMu.Lock()
	defer cloudMu.Unlock()

	// Another dial may have logged in while we waited for the lock.
	if v, ok := cloudCache.Load(email); ok {
		return v.(*wyze.Cloud), nil
	}

	cloud := wyze.NewCloud(cfg.APIKey, cfg.APIID)

	if err := cloud.Login(email, cfg.Password); err != nil {
		return nil, err
	}

	cloudCache.Store(email, cloud)
	return cloud, nil
}

// dialProducer selects the protocol for a wyze:// source: explicit via the
// proto parameter, otherwise TUTK first with a Gwell fallback. GW_ hosts
// are Gwell cameras by construction and skip the doomed TUTK attempt.
func dialProducer(rawURL string) (core.Producer, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}

	switch u.Query().Get("proto") {
	case "gwell":
		return dialGwell(rawURL)
	case "tutk":
		return wyze.NewProducer(rawURL)
	}

	if strings.HasPrefix(strings.ToUpper(u.Hostname()), "GW_") {
		return dialGwell(rawURL)
	}

	prod, tutkErr := wyze.NewProducer(rawURL)
	if tutkErr == nil {
		return prod, nil
	}

	gwellProd, gwellErr := dialGwell(rawURL)
	if gwellErr == nil {
		return gwellProd, nil
	}

	return nil, fmt.Errorf("wyze: tutk: %v; gwell: %w", tutkErr, gwellErr)
}

// dialGwell connects to a Gwell protocol camera. Mars credentials come from
// access_id/access_token URL parameters or from a configured Wyze account.
func dialGwell(rawURL string) (core.Producer, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}

	host, mac, err := gwell.ParseSourceURL(rawURL)
	if err != nil {
		return nil, err
	}

	token, wakeup, err := gwellToken(rawURL, mac)
	if err != nil {
		return nil, err
	}

	lanIP := ""
	if ip := net.ParseIP(host); ip != nil {
		lanIP = host
	}

	cfg := gwell.Config{
		Token:       token,
		CameraLanIP: lanIP,
		DeviceMAC:   mac,
		OnWakeup:    wakeup,
	}
	if tid := u.Query().Get("tid"); tid != "" {
		if v, err := strconv.ParseUint(tid, 0, 64); err == nil {
			cfg.DeviceTID = v
		}
	}
	if wakeDisabled(u.Query()) {
		cfg.CallTimeout = peekCallTimeout
		return dialGwellPeek(cfg, rawURL, mac)
	}

	return gwell.NewProducer(cfg, rawURL)
}

// peekCallTimeout bounds the CALLING retry window in wake=0 (peek) mode:
// an already-awake camera answers within a second or two, while a sleeping
// one stays silent, so there is nothing to wait for.
const peekCallTimeout = 8 * time.Second

// peekFreshMedia is used when a peek consumer disconnects before the camera's
// own end is observed: recent media means the camera was still streaming and
// a reconnect may reattach, while stale media means the live view had ended.
const peekFreshMedia = 5 * time.Second

type peekState int

const (
	peekUnknown peekState = iota
	peekStreaming
	peekEnding
	peekAsleep
)

var peekStates sync.Map // MAC -> peekState

// peekProducer marks a wake=0 producer as non-retryable. The stream layer
// closes its consumer instead of reconnecting after the camera ends its
// live view.
type peekProducer struct {
	*gwell.Producer
	mac string
}

func (p *peekProducer) Start() error {
	err := p.Producer.Start()
	if errors.Is(err, gwell.ErrSilent) || p.Producer.LastMediaAge() >= peekFreshMedia {
		peekStates.Store(p.mac, peekEnding)
	}
	if err == nil {
		err = errors.New("session ended")
	}
	log.Debug().Err(err).Str("mac", p.mac).Msg("gwell: peek session ended")
	return fmt.Errorf("%w: %v", core.ErrNoReconnect, err)
}

// dialGwellPeek only calls the camera when Mars reports it present after it
// has been observed absent. It never sends a cloud wake or CALLING while the
// camera is still in its post-live-view tail.
func dialGwellPeek(cfg gwell.Config, rawURL, mac string) (core.Producer, error) {
	state, _ := peekStates.Load(mac)
	st, _ := state.(peekState)

	if st == peekEnding || st == peekAsleep {
		present, err := gwell.ProbeDevice(cfg)
		if err != nil {
			return nil, err
		}
		if !present {
			peekStates.Store(mac, peekAsleep)
			return nil, fmt.Errorf("%w: gwell: camera is asleep", core.ErrNoReconnect)
		}
		if st == peekEnding {
			return nil, fmt.Errorf("%w: gwell: camera is still ending its live view", core.ErrNoReconnect)
		}
	}

	prod, err := gwell.NewProducer(cfg, rawURL)
	if err != nil {
		switch {
		case errors.Is(err, gwell.ErrDeviceAbsent):
			peekStates.Store(mac, peekAsleep)
			return nil, fmt.Errorf("%w: %v", core.ErrNoReconnect, err)
		case errors.Is(err, gwell.ErrSilent), errors.Is(err, gwell.ErrCameraSilent):
			peekStates.Store(mac, peekEnding)
			return nil, fmt.Errorf("%w: %v", core.ErrNoReconnect, err)
		}
		return nil, err
	}

	peekStates.Store(mac, peekStreaming)
	return &peekProducer{Producer: prod, mac: mac}, nil
}

// wakeDisabled reports whether the source URL opts out of cloud wakeups
// ("wake=0"): connect only if the camera is already awake, e.g. from a
// motion event, and fail fast otherwise.
func wakeDisabled(query url.Values) bool {
	switch strings.ToLower(query.Get("wake")) {
	case "0", "no", "false", "off":
		return true
	}
	return false
}

// lookupCamera resolves device info with a cache: the wakeup path runs
// every ~20s during a doorbell call and must not fetch the full device
// list from the cloud API each time.
type cameraCacheEntry struct {
	cam *wyze.Camera
	at  time.Time
}

const cameraCacheTTL = time.Hour

var cameraCache sync.Map // "email\x00MAC" -> cameraCacheEntry
var cameraMu sync.Mutex

func lookupCamera(cloud *wyze.Cloud, email, bareMAC string) (*wyze.Camera, error) {
	key := email + "\x00" + bareMAC

	load := func() (*wyze.Camera, bool) {
		v, ok := cameraCache.Load(key)
		if !ok {
			return nil, false
		}
		entry := v.(cameraCacheEntry)
		if time.Since(entry.at) >= cameraCacheTTL {
			return nil, false
		}
		return entry.cam, true
	}

	if cam, ok := load(); ok {
		return cam, nil
	}

	cameraMu.Lock()
	defer cameraMu.Unlock()

	if cam, ok := load(); ok {
		return cam, nil
	}

	cam, err := cloud.GetCameraByMACSuffix(bareMAC)
	if err != nil {
		return nil, err
	}
	cameraCache.Store(key, cameraCacheEntry{cam: cam, at: time.Now()})
	return cam, nil
}

// gwellToken resolves the Mars access token: from explicit URL parameters or
// by logging into a configured Wyze account and registering the device.
// The second return value wakes the camera (sleeping battery devices).
func gwellToken(rawURL string, mac string) (*gwell.AccessToken, func() error, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, nil, err
	}
	query := u.Query()

	if id, token := query.Get("access_id"), query.Get("access_token"); id != "" && token != "" {
		t, err := gwell.ParseAccessToken(id, token)
		return t, nil, err
	}

	emails := make([]string, 0, len(accounts))
	if email := query.Get("email"); email != "" {
		emails = append(emails, email)
	} else {
		for email := range accounts {
			emails = append(emails, email)
		}
		sort.Strings(emails)
	}

	if len(emails) == 0 {
		return nil, nil, fmt.Errorf("gwell: no wyze account configured (add one to the wyze config section or pass access_id/access_token in the URL)")
	}

	// peek mode (wake=0): never send cloud wakeups, so a sleeping
	// camera is left alone and the dial fails fast instead
	noWake := wakeDisabled(query)

	var lastErr error
	for _, email := range emails {
		cloud, err := getCloud(email)
		if err != nil {
			lastErr = err
			continue
		}

		creds, err := cloud.GetGwellCredentials(mac)
		if err != nil {
			lastErr = err
			continue
		}

		token, err := gwell.ParseAccessToken(creds.AccessID, creds.AccessToken)
		if err != nil {
			lastErr = err
			continue
		}

		if noWake {
			return token, nil, nil
		}

		// wakeup closure: re-wake the (possibly sleeping) camera on demand
		wakeup := func() error {
			cam, err := lookupCamera(cloud, email, mac)
			if err != nil {
				return err
			}
			return cloud.WakeupDevice(cam.MAC, cam.ProductModel)
		}

		// best effort: wake battery powered Gwell cameras (doorbells)
		if cam, err := lookupCamera(cloud, email, mac); err == nil {
			if err := cloud.WakeupDevice(cam.MAC, cam.ProductModel); err != nil {
				log.Debug().Msgf("gwell: wakeup %s: %v", cam.MAC, err)
			} else {
				log.Debug().Msgf("gwell: wakeup sent to %s (%s)", cam.MAC, cam.ProductModel)
			}
		}

		return token, wakeup, nil
	}

	return nil, nil, lastErr
}

func apiWyze(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "GET":
		apiDeviceList(w, r)
	case "POST":
		apiAuth(w, r)
	}
}

func apiDeviceList(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()

	email := query.Get("id")
	if email == "" {
		accountList := make([]string, 0, len(accounts))
		for id := range accounts {
			accountList = append(accountList, id)
		}
		api.ResponseJSON(w, accountList)
		return
	}

	err := func() error {
		cloud, err := getCloud(email)
		if err != nil {
			return err
		}

		cameras, err := cloud.GetCameraList()
		if err != nil {
			return err
		}

		var items []*api.Source
		for _, cam := range cameras {
			items = append(items, &api.Source{
				Name: cam.Nickname,
				Info: fmt.Sprintf("%s | %s | %s", cam.ProductModel, cam.MAC, cam.IP),
				URL:  buildStreamURL(cam),
			})
		}

		api.ResponseSources(w, items)
		return nil
	}()

	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func apiAuth(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	email := r.Form.Get("email")
	password := r.Form.Get("password")
	apiKey := r.Form.Get("api_key")
	apiID := r.Form.Get("api_id")

	if email == "" || password == "" || apiKey == "" || apiID == "" {
		http.Error(w, "email, password, api_key and api_id required", http.StatusBadRequest)
		return
	}

	// Try to login
	cloud := wyze.NewCloud(apiKey, apiID)

	if err := cloud.Login(email, password); err != nil {
		// Check for MFA error
		var authErr *wyze.AuthError
		if ok := isAuthError(err, &authErr); ok {
			w.Header().Set("Content-Type", api.MimeJSON)
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(authErr)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	cfg := map[string]string{
		"password": password,
		"api_key":  apiKey,
		"api_id":   apiID,
	}

	if err := app.PatchConfig([]string{"wyze", email}, cfg); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	if accounts == nil {
		accounts = make(map[string]AccountConfig)
	}
	accounts[email] = AccountConfig{
		APIKey:   apiKey,
		APIID:    apiID,
		Password: password,
	}

	cameras, err := cloud.GetCameraList()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	var items []*api.Source
	for _, cam := range cameras {
		items = append(items, &api.Source{
			Name: cam.Nickname,
			Info: fmt.Sprintf("%s | %s | %s", cam.ProductModel, cam.MAC, cam.IP),
			URL:  buildStreamURL(cam),
		})
	}

	api.ResponseSources(w, items)
}

func buildStreamURL(cam *wyze.Camera) string {
	query := url.Values{}

	if cam.Gwell {
		// Gwell cameras: the MAC parameter carries the GW_ identifier, the
		// dialer resolves credentials from the account and matches the
		// device by its bare MAC suffix.
		query.Set("proto", "gwell")
		query.Set("mac", cam.MAC)
		query.Set("model", cam.ProductModel)
		host := cam.IP
		if host == "" {
			host = cam.MAC // relay-only: no direct LAN address
		}
		return fmt.Sprintf("wyze://%s?%s", host, query.Encode())
	}

	query.Set("uid", cam.P2PID)
	query.Set("enr", cam.ENR)
	query.Set("mac", cam.MAC)
	query.Set("model", cam.ProductModel)

	if cam.DTLS == 1 {
		query.Set("dtls", "true")
	}

	return fmt.Sprintf("wyze://%s?%s", cam.IP, query.Encode())
}

func isAuthError(err error, target **wyze.AuthError) bool {
	if e, ok := err.(*wyze.AuthError); ok {
		*target = e
		return true
	}
	return false
}
