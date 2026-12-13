// Package wakewebhook provides an owner-only, SSRF-safe outbound HTTPS webhook
// dispatcher for wake notifications (such as cloud bot routines).
//
// Configuration and credentials are stored in a private 0600 JSON file outside
// the application's SQL database and portable backups, never exposed to MCP or
// SQL, and never returned in full over HTTP.
package wakewebhook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"

	"github.com/pocketcontext-labs/pocketcontext-core/atomicfile"
)

const (
	storeKey          = "core.wakewebhook.dispatcher"
	maxTopics         = 32
	maxURLLength      = 2048
	maxSecretLength   = 1024
	deliveryTimeout   = 10 * time.Second
	maxQueuedEvents   = 64
)

var topicPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Config configures one application's outbound wake webhook dispatcher.
type Config struct {
	// StorePath is the 0600 file path in the private cache holding the binding.
	StorePath string
	// AppName is a short identifier included in outgoing payloads (e.g. "forms").
	AppName string
	// Origin returns the canonical workspace origin (e.g. https://host) if known.
	Origin func() string
	// Client overrides the outbound HTTP client (primarily for unit tests).
	Client *http.Client
	// AllowPrivateTargets permits loopback/private targets (unit tests only).
	AllowPrivateTargets bool
}

// Event is one minimal, privacy-safe notification payload sent to the webhook.
type Event struct {
	Event    string `json:"event"`
	App      string `json:"app,omitempty"`
	Origin   string `json:"origin,omitempty"`
	TopicID  string `json:"topic_id,omitempty"`
	RecordID string `json:"record_id,omitempty"`
	Summary  string `json:"summary,omitempty"`
	Test     bool   `json:"test,omitempty"`
	At       string `json:"at"`
}

// Status is the non-sensitive summary returned to the authenticated owner UI.
type Status struct {
	Enabled          bool     `json:"enabled"`
	URLConfigured    bool     `json:"url_configured"`
	ReceiverHost     string   `json:"receiver_host,omitempty"`
	SecretConfigured bool     `json:"secret_configured"`
	Topics           []string `json:"topics"`
	LastStatus       int      `json:"last_status,omitempty"`
	LastError        string   `json:"last_error,omitempty"`
	LastDeliveryAt   string   `json:"last_delivery_at,omitempty"`
	LastTestOK       bool     `json:"last_test_ok"`
	LastTestAt       string   `json:"last_test_at,omitempty"`
}

type persistedConfig struct {
	Enabled        bool     `json:"enabled"`
	URL            string   `json:"url,omitempty"`
	Secret         string   `json:"secret,omitempty"`
	Topics         []string `json:"topics,omitempty"`
	LastStatus     int      `json:"last_status,omitempty"`
	LastError      string   `json:"last_error,omitempty"`
	LastDeliveryAt string   `json:"last_delivery_at,omitempty"`
	LastTestOK     bool     `json:"last_test_ok,omitempty"`
	LastTestAt     string   `json:"last_test_at,omitempty"`
}

// Dispatcher manages webhook settings, validation, test pings, and async delivery.
type Dispatcher struct {
	cfg    Config
	client *http.Client

	mu     sync.Mutex
	state  persistedConfig
	loaded bool
	queue  []Event
	busy   bool
}

// New creates a configured Dispatcher.
func New(cfg Config) *Dispatcher {
	cli := cfg.Client
	if cli == nil {
		cli = safeOutboundClient(cfg.AllowPrivateTargets)
	}
	return &Dispatcher{
		cfg:    cfg,
		client: cli,
	}
}

// Attach stores d on app.Store() so Notify(app, ev) can dispatch from any hook.
func (d *Dispatcher) Attach(app core.App) {
	if app != nil {
		app.Store().Set(storeKey, d)
	}
}

// FromApp returns the Dispatcher attached to app, or nil.
func FromApp(app core.App) *Dispatcher {
	if app == nil {
		return nil
	}
	d, _ := app.Store().Get(storeKey).(*Dispatcher)
	return d
}

// Notify enqueues an async webhook delivery if a Dispatcher is attached,
// enabled, configured, and matches ev.TopicID. Never blocks or fails a caller.
func Notify(app core.App, ev Event) {
	if d := FromApp(app); d != nil {
		d.Notify(ev)
	}
}

func (d *Dispatcher) loadLocked() {
	if d.loaded {
		return
	}
	d.loaded = true
	if d.cfg.StorePath == "" {
		return
	}
	raw, err := os.ReadFile(d.cfg.StorePath)
	if err != nil {
		return
	}
	var st persistedConfig
	if json.Unmarshal(raw, &st) == nil {
		d.state = st
	}
}

func (d *Dispatcher) saveLocked() error {
	if d.cfg.StorePath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(d.cfg.StorePath), 0o700); err != nil {
		return errors.New("webhook settings storage unavailable")
	}
	raw, err := json.MarshalIndent(d.state, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.WriteAtomic(d.cfg.StorePath, append(raw, '\n'), 0o600)
}

func receiverHost(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func (d *Dispatcher) statusLocked() Status {
	topics := slices.Clone(d.state.Topics)
	if topics == nil {
		topics = []string{}
	}
	return Status{
		Enabled:          d.state.Enabled,
		URLConfigured:    d.state.URL != "",
		ReceiverHost:     receiverHost(d.state.URL),
		SecretConfigured: d.state.Secret != "",
		Topics:           topics,
		LastStatus:       d.state.LastStatus,
		LastError:        d.state.LastError,
		LastDeliveryAt:   d.state.LastDeliveryAt,
		LastTestOK:       d.state.LastTestOK,
		LastTestAt:       d.state.LastTestAt,
	}
}

// Status returns the non-sensitive webhook status.
func (d *Dispatcher) Status() Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.loadLocked()
	return d.statusLocked()
}

// UpdateInput carries partial or full updates from the owner settings form.
type UpdateInput struct {
	Enabled *bool     `json:"enabled"`
	URL     *string   `json:"url"`
	Secret  *string   `json:"secret"`
	Topics  *[]string `json:"topics"`
	Clear   bool      `json:"clear"`
}

// Update validates and persists owner-supplied webhook configuration.
func (d *Dispatcher) Update(in UpdateInput) (Status, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.loadLocked()

	if in.Clear {
		d.state = persistedConfig{}
		if err := d.saveLocked(); err != nil {
			return Status{}, err
		}
		return d.statusLocked(), nil
	}

	next := d.state
	if in.URL != nil {
		u := strings.TrimSpace(*in.URL)
		if u == "" {
			next.URL = ""
		} else {
			if err := validateWebhookURL(u, d.cfg.AllowPrivateTargets); err != nil {
				return Status{}, err
			}
			next.URL = u
		}
	}
	if in.Secret != nil {
		s := strings.TrimSpace(*in.Secret)
		if len(s) > maxSecretLength {
			return Status{}, errors.New("webhook secret is too long")
		}
		if strings.ContainsAny(s, "\r\n\x00") {
			return Status{}, errors.New("webhook secret contains invalid characters")
		}
		next.Secret = s
	}
	if in.Topics != nil {
		clean, err := sanitizeTopics(*in.Topics)
		if err != nil {
			return Status{}, err
		}
		next.Topics = clean
	}
	if in.Enabled != nil {
		if *in.Enabled && (next.URL == "" || next.Secret == "") {
			return Status{}, errors.New("paste both the webhook URL and secret before enabling")
		}
		next.Enabled = *in.Enabled
	}
	if next.URL == "" || next.Secret == "" {
		next.Enabled = false
	}

	d.state = next
	if err := d.saveLocked(); err != nil {
		return Status{}, err
	}
	return d.statusLocked(), nil
}

// TestResult reports the outcome of a synchronous diagnostic webhook ping.
type TestResult struct {
	OK         bool   `json:"ok"`
	StatusCode int    `json:"status_code,omitempty"`
	Error      string `json:"error,omitempty"`
	TestedAt   string `json:"tested_at"`
}

// Test sends one synchronous test event to the configured webhook URL.
func (d *Dispatcher) Test(ctx context.Context, topicID string) (TestResult, error) {
	d.mu.Lock()
	d.loadLocked()
	targetURL := d.state.URL
	secret := d.state.Secret
	d.mu.Unlock()

	if targetURL == "" || secret == "" {
		return TestResult{}, errors.New("save a webhook URL and secret first")
	}

	now := time.Now().UTC().Format(time.RFC3339)
	ev := Event{
		Event:   "test",
		App:     d.cfg.AppName,
		Origin:  d.origin(),
		TopicID: sanitizeTopic(topicID),
		Summary: "Connection test ping. Reply briefly confirming you received this webhook.",
		Test:    true,
		At:      now,
	}

	statusCode, errMsg := d.deliverOnce(ctx, targetURL, secret, ev)
	ok := errMsg == "" && statusCode >= 200 && statusCode < 300

	d.mu.Lock()
	d.loadLocked()
	d.state.LastStatus = statusCode
	d.state.LastError = errMsg
	d.state.LastDeliveryAt = now
	d.state.LastTestOK = ok
	d.state.LastTestAt = now
	_ = d.saveLocked()
	d.mu.Unlock()

	return TestResult{
		OK:         ok,
		StatusCode: statusCode,
		Error:      errMsg,
		TestedAt:   now,
	}, nil
}

// Notify enqueues a non-blocking outbound delivery when enabled and matching.
func (d *Dispatcher) Notify(ev Event) {
	d.mu.Lock()
	d.loadLocked()
	if !d.state.Enabled || d.state.URL == "" || d.state.Secret == "" {
		d.mu.Unlock()
		return
	}
	topic := sanitizeTopic(ev.TopicID)
	if len(d.state.Topics) > 0 && topic != "" && !slices.Contains(d.state.Topics, topic) {
		d.mu.Unlock()
		return
	}
	if ev.App == "" {
		ev.App = d.cfg.AppName
	}
	if ev.Origin == "" {
		ev.Origin = d.origin()
	}
	if ev.At == "" {
		ev.At = time.Now().UTC().Format(time.RFC3339)
	}
	ev.TopicID = topic

	if len(d.queue) >= maxQueuedEvents {
		copy(d.queue, d.queue[1:])
		d.queue[len(d.queue)-1] = ev
	} else {
		d.queue = append(d.queue, ev)
	}
	launch := false
	if !d.busy {
		d.busy = true
		launch = true
	}
	d.mu.Unlock()

	if launch {
		go d.drainLoop()
	}
}

func (d *Dispatcher) drainLoop() {
	for {
		d.mu.Lock()
		if len(d.queue) == 0 {
			d.busy = false
			d.mu.Unlock()
			return
		}
		ev := d.queue[0]
		d.queue = d.queue[1:]
		targetURL := d.state.URL
		secret := d.state.Secret
		enabled := d.state.Enabled
		d.mu.Unlock()

		if !enabled || targetURL == "" || secret == "" {
			continue
		}

		var statusCode int
		var errMsg string
		for attempt := 0; attempt < 3; attempt++ {
			if attempt > 0 {
				time.Sleep(time.Duration(attempt) * 2 * time.Second)
			}
			ctx, cancel := context.WithTimeout(context.Background(), deliveryTimeout)
			statusCode, errMsg = d.deliverOnce(ctx, targetURL, secret, ev)
			cancel()
			if errMsg == "" && statusCode >= 200 && statusCode < 300 {
				break
			}
			if statusCode >= 400 && statusCode < 500 && statusCode != http.StatusTooManyRequests {
				break
			}
		}

		now := time.Now().UTC().Format(time.RFC3339)
		d.mu.Lock()
		d.loadLocked()
		d.state.LastStatus = statusCode
		d.state.LastError = errMsg
		d.state.LastDeliveryAt = now
		_ = d.saveLocked()
		d.mu.Unlock()
	}
}

func (d *Dispatcher) deliverOnce(ctx context.Context, targetURL, secret string, ev Event) (int, string) {
	body, err := json.Marshal(ev)
	if err != nil {
		return 0, "could not encode webhook payload"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return 0, "invalid webhook URL"
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+secret)

	resp, err := d.client.Do(req)
	if err != nil {
		return 0, fmt.Sprintf("delivery failed: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Sprintf("receiver returned HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, ""
}

func (d *Dispatcher) origin() string {
	if d.cfg.Origin != nil {
		if o := strings.TrimRight(strings.TrimSpace(d.cfg.Origin()), "/"); o != "" {
			return o
		}
	}
	for _, env := range []string{"DROP_WAKE_HOST", "DROP_DOMAIN"} {
		if h := strings.TrimSpace(os.Getenv(env)); h != "" {
			return "https://" + h
		}
	}
	return ""
}

// RegisterRoutes mounts owner-only webhook management endpoints under apiPrefix:
//   - GET  <apiPrefix>/wake-webhook
//   - POST <apiPrefix>/wake-webhook
//   - POST <apiPrefix>/wake-webhook-test
func (d *Dispatcher) RegisterRoutes(e *core.ServeEvent, apiPrefix string) error {
	prefix := strings.TrimRight(strings.TrimSpace(apiPrefix), "/")
	if prefix == "" || !strings.HasPrefix(prefix, "/") {
		return errors.New("wakewebhook: apiPrefix must start with /")
	}

	e.Router.GET(prefix+"/wake-webhook", func(re *core.RequestEvent) error {
		re.Response.Header().Set("Cache-Control", "no-store")
		return re.JSON(http.StatusOK, d.Status())
	}).Bind(apis.RequireAuth("users"))

	e.Router.POST(prefix+"/wake-webhook", func(re *core.RequestEvent) error {
		re.Response.Header().Set("Cache-Control", "no-store")
		var in UpdateInput
		if re.Request.Body != nil {
			dec := json.NewDecoder(io.LimitReader(re.Request.Body, 8192))
			if err := dec.Decode(&in); err != nil && !errors.Is(err, io.EOF) {
				return re.JSON(http.StatusBadRequest, map[string]any{"message": "invalid JSON body"})
			}
		}
		st, err := d.Update(in)
		if err != nil {
			return re.JSON(http.StatusBadRequest, map[string]any{"message": err.Error()})
		}
		return re.JSON(http.StatusOK, st)
	}).Bind(apis.RequireAuth("users"))

	e.Router.POST(prefix+"/wake-webhook-test", func(re *core.RequestEvent) error {
		re.Response.Header().Set("Cache-Control", "no-store")
		var body struct {
			Topic string `json:"topic"`
		}
		if re.Request.Body != nil {
			dec := json.NewDecoder(io.LimitReader(re.Request.Body, 4096))
			if err := dec.Decode(&body); err != nil && !errors.Is(err, io.EOF) {
				return re.JSON(http.StatusBadRequest, map[string]any{"message": "invalid JSON body"})
			}
		}
		ctx, cancel := context.WithTimeout(re.Request.Context(), deliveryTimeout)
		defer cancel()
		res, err := d.Test(ctx, body.Topic)
		if err != nil {
			return re.JSON(http.StatusBadRequest, map[string]any{"message": err.Error()})
		}
		return re.JSON(http.StatusOK, res)
	}).Bind(apis.RequireAuth("users"))

	return nil
}

func validateWebhookURL(raw string, allowPrivate bool) error {
	if len(raw) > maxURLLength || strings.ContainsAny(raw, " \t\r\n\x00") {
		return errors.New("webhook URL is invalid or too long")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return errors.New("webhook URL must be a valid https:// URL")
	}
	if !allowPrivate && u.Scheme != "https" {
		return errors.New("webhook URL must start with https://")
	}
	if allowPrivate && u.Scheme != "https" && u.Scheme != "http" {
		return errors.New("webhook URL must be http:// or https://")
	}
	if allowPrivate {
		return nil
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".localhost") {
		return errors.New("webhook URL must point to a public internet host")
	}
	if ip := net.ParseIP(host); ip != nil && isPrivateOrLocalIP(ip) {
		return errors.New("webhook URL cannot target a private or loopback IP address")
	}
	return nil
}

func isPrivateOrLocalIP(ip net.IP) bool {
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() ||
		ip.IsMulticast()
}

func safeOutboundClient(allowPrivate bool) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Client{
		Timeout: deliveryTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if allowPrivate {
					return dialer.DialContext(ctx, network, addr)
				}
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
				if err != nil || len(ips) == 0 {
					return nil, errors.New("could not resolve webhook host")
				}
				for _, ipa := range ips {
					if isPrivateOrLocalIP(ipa.IP) {
						return nil, errors.New("webhook host resolves to a private or loopback IP")
					}
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
			},
		},
	}
}

func sanitizeTopic(topic string) string {
	topic = strings.TrimSpace(topic)
	if topic == "" || !topicPattern.MatchString(topic) {
		return ""
	}
	return topic
}

func sanitizeTopics(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return []string{}, nil
	}
	var out []string
	seen := map[string]bool{}
	for _, item := range raw {
		for _, part := range strings.Split(item, ",") {
			t := strings.TrimSpace(part)
			if t == "" {
				continue
			}
			if !topicPattern.MatchString(t) {
				return nil, fmt.Errorf("invalid topic %q", t)
			}
			if !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
			if len(out) > maxTopics {
				return nil, fmt.Errorf("at most %d topics are allowed", maxTopics)
			}
		}
	}
	if out == nil {
		return []string{}, nil
	}
	return out, nil
}
