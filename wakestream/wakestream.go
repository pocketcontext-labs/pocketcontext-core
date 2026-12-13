// Package wakestream implements the wake_stream_v1 zero-wake SSE doorbell
// protocol for standalone and Drop-hosted applications.
//
// In standalone/development mode the application serves GET /.well-known/drop/wake
// directly with HMAC-SHA256 bearer tokens (pcw1.<payload>.<sig>). On Drop nodes,
// private-ingress intercepts GET /.well-known/drop/wake before the sleeping
// microVM wakes, and the guest forwards rings via POST /_drop/wake over its
// loopback host-services channel.
//
// Doorbell events carry only opaque monotonic sequence numbers and optional
// opaque topic identifiers — never user prose, PII, or secrets.
package wakestream

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
	"strconv"
	"strings"
	"sync"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"

	"github.com/pocketcontext-labs/pocketcontext-core/atomicfile"
)

const (
	// PublicPath is the shared SSE doorbell endpoint served directly in
	// standalone/dev mode and intercepted by Drop private-ingress on Drop nodes
	// without waking sleeping microVMs.
	PublicPath = "/.well-known/drop/wake"

	// GuestForwardPath is the loopback host-services path used by Drop guests
	// to notify the node-local wake broker.
	GuestForwardPath = "/_drop/wake"

	// TokenPrefix identifies wake_stream_v1 HMAC bearer tokens.
	TokenPrefix = "pcw1."

	RingSize         = 256
	MaxSubscribers   = 32
	MaxTopics        = 32
	DefaultKeepalive = 25 * time.Second

	brokerStoreKey = "core.wakestream.broker"
	hmacDomain     = "drop-wake-v1\x00"
)

var topicPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Event is one opaque doorbell notification in the in-memory ring buffer.
type Event struct {
	Seq   uint64 `json:"seq"`
	Topic string `json:"topic,omitempty"`
	At    string `json:"at,omitempty"`
}

// TokenPayload is the signed JSON body inside a pcw1.<payload>.<sig> token.
type TokenPayload struct {
	App    string   `json:"app"`
	Iat    int64    `json:"iat"`
	Topics []string `json:"topics,omitempty"`
}

// StatusSnapshot reports live doorbell status without exposing any secret or token.
type StatusSnapshot struct {
	Mode                string   `json:"mode"`
	Configured          bool     `json:"configured"`
	WakePath            string   `json:"wake_path"`
	WakeHost            string   `json:"wake_host,omitempty"`
	SubscribersTotal    int      `json:"subscribers_total"`
	WildcardSubscribers int      `json:"wildcard_subscribers"`
	ConnectedTopics     []string `json:"connected_topics"`
}

// Config configures one application's wake stream broker.
type Config struct {
	// KeyPath is the local 0600 key file used when DROP_WAKE_SECRET is absent.
	KeyPath string
	// AppIDEnvs lists environment variables checked in order for the app ID.
	// When empty, DROP_APP_ID is checked and "local" is used as fallback.
	AppIDEnvs []string
	// DropEndpoint overrides the loopback host-services URL used to forward
	// rings. When empty, DetectDropEndpoint() is used.
	DropEndpoint string
	// DisableDropForward disables auto-detection of the Drop host-services
	// loopback endpoint (primarily for unit tests).
	DisableDropForward bool
	// WakeHost overrides the canonical platform hostname advertised to clients.
	// When empty, DROP_WAKE_HOST and DROP_DOMAIN are checked.
	WakeHost string
	// Keepalive is the SSE comment keepalive interval (defaults to 25s).
	Keepalive time.Duration
	// CustomDomainGuard, if non-nil, rejects requests arriving on a public
	// custom domain with 404 before serving /.well-known/drop/wake.
	IsCustomDomain func(*http.Request) bool
}

type subscriber struct {
	ch     chan Event
	topics map[string]bool // empty = subscribe to all topics
}

func (s *subscriber) matches(topic string) bool {
	if len(s.topics) == 0 || topic == "" {
		return true
	}
	return s.topics[topic]
}

// Broker manages local SSE subscribers, token minting/verification, and
// non-blocking Drop host-services forwarding for one application instance.
type Broker struct {
	cfg              Config
	queueID          string
	dropWakeEndpoint string
	dropClient       *http.Client
	keepalive        time.Duration

	keyMu       sync.Mutex
	mu          sync.Mutex
	seq         uint64
	ring        []Event
	subs        map[uint64]*subscriber
	nextSub     uint64
	forwardBusy bool
	forwardQ    []string
}

// New creates a configured Broker.
func New(cfg Config) *Broker {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		now := time.Now().UnixNano()
		for i := range raw {
			raw[i] = byte(now >> uint((i%8)*8))
		}
	}
	ep := strings.TrimRight(strings.TrimSpace(cfg.DropEndpoint), "/")
	if ep == "" && !cfg.DisableDropForward {
		ep = DetectDropEndpoint()
	}
	ka := cfg.Keepalive
	if ka <= 0 {
		ka = DefaultKeepalive
	}
	return &Broker{
		cfg:              cfg,
		queueID:          hex.EncodeToString(raw[:]),
		dropWakeEndpoint: ep,
		dropClient: &http.Client{
			Timeout: 2 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		keepalive: ka,
		ring:      make([]Event, 0, RingSize),
		subs:      make(map[uint64]*subscriber),
	}
}

// Attach stores b on app.Store() so Ring(app, topic) can find it anywhere.
func (b *Broker) Attach(app core.App) {
	if app != nil {
		app.Store().Set(brokerStoreKey, b)
	}
}

// FromApp returns the Broker attached to app, or nil if none is configured.
func FromApp(app core.App) *Broker {
	if app == nil {
		return nil
	}
	b, _ := app.Store().Get(brokerStoreKey).(*Broker)
	return b
}

// Ring rings the attached broker for topic (or "" for broadcast). It is
// non-blocking, safe when no broker is attached, and never fails a caller.
func Ring(app core.App, topic string) uint64 {
	b := FromApp(app)
	if b == nil {
		return 0
	}
	return b.Ring(topic)
}

// DetectDropEndpoint returns the loopback HTTP host-services endpoint from
// DROP_WAKE_ENDPOINT or AWS_ENDPOINT_URL_S3, or "" when not running on Drop.
func DetectDropEndpoint() string {
	for _, env := range []string{"DROP_WAKE_ENDPOINT", "AWS_ENDPOINT_URL_S3"} {
		raw := strings.TrimSpace(os.Getenv(env))
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Port() == "" {
			continue
		}
		ip := net.ParseIP(u.Hostname())
		if ip == nil || !ip.IsLoopback() {
			continue
		}
		return strings.TrimRight(raw, "/")
	}
	return ""
}

// SanitizeTopic validates one opaque topic identifier, returning "" if invalid.
func SanitizeTopic(topic string) string {
	topic = strings.TrimSpace(topic)
	if topic == "" || !topicPattern.MatchString(topic) {
		return ""
	}
	return topic
}

// SanitizeTopics splits, deduplicates, and validates topic filters.
func SanitizeTopics(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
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
				return nil, fmt.Errorf("invalid wake topic %q", t)
			}
			if !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
			if len(out) > MaxTopics {
				return nil, fmt.Errorf("at most %d wake topics are allowed", MaxTopics)
			}
		}
	}
	return out, nil
}

// Ring records an opaque doorbell event, notifies matching local SSE
// subscribers, and asynchronously forwards to Drop host-services when active.
func (b *Broker) Ring(topic string) uint64 {
	topic = SanitizeTopic(topic)
	ev := Event{
		Topic: topic,
		At:    time.Now().UTC().Format(time.RFC3339),
	}
	var launchForward bool

	b.mu.Lock()
	b.seq++
	ev.Seq = b.seq
	if len(b.ring) >= RingSize {
		copy(b.ring, b.ring[1:])
		b.ring[len(b.ring)-1] = ev
	} else {
		b.ring = append(b.ring, ev)
	}
	for _, sub := range b.subs {
		if !sub.matches(topic) {
			continue
		}
		select {
		case sub.ch <- ev:
		default:
			select {
			case <-sub.ch:
			default:
			}
			select {
			case sub.ch <- ev:
			default:
			}
		}
	}
	if b.dropWakeEndpoint != "" {
		if !slices.Contains(b.forwardQ, topic) && len(b.forwardQ) < RingSize {
			b.forwardQ = append(b.forwardQ, topic)
		}
		if !b.forwardBusy {
			b.forwardBusy = true
			launchForward = true
		}
	}
	b.mu.Unlock()

	if launchForward {
		go b.forwardDropWakeLoop()
	}
	return ev.Seq
}

func (b *Broker) forwardDropWakeLoop() {
	for {
		b.mu.Lock()
		if len(b.forwardQ) == 0 {
			b.forwardBusy = false
			b.mu.Unlock()
			return
		}
		topic := b.forwardQ[0]
		b.forwardQ = b.forwardQ[1:]
		b.mu.Unlock()

		b.postDropWake(topic)
	}
}

func (b *Broker) postDropWake(topic string) {
	var body []byte
	if topic != "" {
		body, _ = json.Marshal(map[string]string{"topic": topic})
	}
	req, err := http.NewRequest(http.MethodPost, b.dropWakeEndpoint+GuestForwardPath, bytes.NewReader(body))
	if err != nil {
		return
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := b.dropClient.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
}

func (b *Broker) appID() string {
	envs := b.cfg.AppIDEnvs
	if len(envs) == 0 {
		envs = []string{"DROP_APP_ID"}
	}
	for _, env := range envs {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			return v
		}
	}
	if v := strings.TrimSpace(os.Getenv("DROP_APP_ID")); v != "" {
		return v
	}
	return "local"
}

func (b *Broker) wakeHost() string {
	if h := strings.TrimSpace(b.cfg.WakeHost); h != "" {
		return h
	}
	for _, env := range []string{"DROP_WAKE_HOST", "DROP_DOMAIN"} {
		if h := strings.TrimSpace(os.Getenv(env)); h != "" {
			return h
		}
	}
	return ""
}

func (b *Broker) secretIsExternal() bool {
	return len(strings.TrimSpace(os.Getenv("DROP_WAKE_SECRET"))) >= 16
}

func (b *Broker) mode() string {
	if b.secretIsExternal() || b.dropWakeEndpoint != "" {
		return "drop"
	}
	return "direct"
}

func (b *Broker) keyConfigured() bool {
	if b.secretIsExternal() {
		return true
	}
	if b.cfg.KeyPath == "" {
		return false
	}
	st, err := os.Stat(b.cfg.KeyPath)
	return err == nil && st.Mode().IsRegular() && st.Size() == 32
}

func (b *Broker) secret(rotate bool) ([]byte, error) {
	if env := strings.TrimSpace(os.Getenv("DROP_WAKE_SECRET")); len(env) >= 16 {
		if rotate {
			return nil, errors.New("wake token rotation is managed by Drop for this deployment")
		}
		return []byte(env), nil
	}
	if b.cfg.KeyPath == "" {
		return nil, errors.New("wake stream key storage unavailable")
	}
	b.keyMu.Lock()
	defer b.keyMu.Unlock()
	if !rotate {
		if raw, err := os.ReadFile(b.cfg.KeyPath); err == nil && len(raw) == 32 {
			return raw, nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(b.cfg.KeyPath), 0o700); err != nil {
		return nil, errors.New("wake stream key storage unavailable")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, errors.New("wake key generation failed")
	}
	if err := atomicfile.WriteAtomic(b.cfg.KeyPath, raw, 0o600); err != nil {
		return nil, errors.New("wake stream key storage unavailable")
	}
	return raw, nil
}

func signPayload(secret []byte, encodedPayload string) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(hmacDomain))
	mac.Write([]byte(encodedPayload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// MintToken creates a signed pcw1.* wake token optionally scoped to topics.
func (b *Broker) MintToken(rotate bool, topics []string) (string, []string, error) {
	cleanTopics, err := SanitizeTopics(topics)
	if err != nil {
		return "", nil, err
	}
	sec, err := b.secret(rotate)
	if err != nil {
		return "", nil, err
	}
	payloadBytes, err := json.Marshal(TokenPayload{
		App:    b.appID(),
		Iat:    time.Now().UTC().Unix(),
		Topics: cleanTopics,
	})
	if err != nil {
		return "", nil, err
	}
	encoded := base64.RawURLEncoding.EncodeToString(payloadBytes)
	sig := signPayload(sec, encoded)
	return TokenPrefix + encoded + "." + sig, cleanTopics, nil
}

// VerifyToken checks a pcw1.* token against the broker's secret and app ID.
func (b *Broker) VerifyToken(token string) (TokenPayload, bool) {
	var zero TokenPayload
	if !strings.HasPrefix(token, TokenPrefix) {
		return zero, false
	}
	rest := strings.TrimPrefix(token, TokenPrefix)
	encoded, gotSig, ok := strings.Cut(rest, ".")
	if !ok || encoded == "" || gotSig == "" || strings.Contains(gotSig, ".") {
		return zero, false
	}
	sec, err := b.secret(false)
	if err != nil {
		return zero, false
	}
	wantSig := signPayload(sec, encoded)
	if !hmac.Equal([]byte(gotSig), []byte(wantSig)) {
		return zero, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return zero, false
	}
	var payload TokenPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return zero, false
	}
	if payload.App != b.appID() {
		return zero, false
	}
	return payload, true
}

// ExtractBearer extracts the wake token from X-Drop-Wake-Token or Bearer auth.
func ExtractBearer(r *http.Request) string {
	if tok := strings.TrimSpace(r.Header.Get("X-Drop-Wake-Token")); tok != "" {
		return tok
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) < 8 || !strings.EqualFold(auth[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(auth[7:])
}

func parseLastEventID(raw string) (queueID string, seq uint64, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, false
	}
	qid, seqStr, found := strings.Cut(raw, ":")
	if !found || qid == "" || seqStr == "" {
		return "", 0, false
	}
	n, err := strconv.ParseUint(seqStr, 10, 64)
	if err != nil {
		return "", 0, false
	}
	return qid, n, true
}

func resolveTopics(tokenTopics, queryTopics []string) (map[string]bool, error) {
	requested, err := SanitizeTopics(queryTopics)
	if err != nil {
		return nil, err
	}
	if len(tokenTopics) > 0 {
		allowed := make(map[string]bool, len(tokenTopics))
		for _, t := range tokenTopics {
			allowed[t] = true
		}
		if len(requested) == 0 {
			return allowed, nil
		}
		filtered := make(map[string]bool, len(requested))
		for _, t := range requested {
			if !allowed[t] {
				return nil, fmt.Errorf("topic %q is outside this wake token's scope", t)
			}
			filtered[t] = true
		}
		return filtered, nil
	}
	if len(requested) == 0 {
		return nil, nil
	}
	out := make(map[string]bool, len(requested))
	for _, t := range requested {
		out[t] = true
	}
	return out, nil
}

// Stats returns the current queue ID, sequence, and matching subscriber count.
func (b *Broker) Stats(topic string) (queueID string, seq uint64, subscribers int) {
	topic = SanitizeTopic(topic)
	b.mu.Lock()
	defer b.mu.Unlock()
	if topic == "" {
		return b.queueID, b.seq, len(b.subs)
	}
	count := 0
	for _, sub := range b.subs {
		if sub.matches(topic) {
			count++
		}
	}
	return b.queueID, b.seq, count
}

// Status returns a non-sensitive snapshot of the wake broker's state.
func (b *Broker) Status() StatusSnapshot {
	b.mu.Lock()
	total := len(b.subs)
	wildcard := 0
	seen := map[string]bool{}
	var topics []string
	for _, sub := range b.subs {
		if len(sub.topics) == 0 {
			wildcard++
			continue
		}
		for t := range sub.topics {
			if !seen[t] {
				seen[t] = true
				topics = append(topics, t)
			}
		}
	}
	b.mu.Unlock()
	slices.Sort(topics)
	if topics == nil {
		topics = []string{}
	}
	return StatusSnapshot{
		Mode:                b.mode(),
		Configured:          b.keyConfigured(),
		WakePath:            PublicPath,
		WakeHost:            b.wakeHost(),
		SubscribersTotal:    total,
		WildcardSubscribers: wildcard,
		ConnectedTopics:     topics,
	}
}

// RegisterRoutes mounts the owner-only wake management endpoints under apiPrefix
// (e.g. "/api/forms") and the self-authenticated SSE endpoint at
// GET /.well-known/drop/wake.
func (b *Broker) RegisterRoutes(e *core.ServeEvent, apiPrefix string) error {
	prefix := strings.TrimRight(strings.TrimSpace(apiPrefix), "/")
	if prefix == "" || !strings.HasPrefix(prefix, "/") {
		return errors.New("wakestream: apiPrefix must start with /")
	}

	// Owner-only read-only wake status (never mints or exposes tokens).
	e.Router.GET(prefix+"/wake-status", func(re *core.RequestEvent) error {
		re.Response.Header().Set("Cache-Control", "no-store")
		return re.JSON(http.StatusOK, b.Status())
	}).Bind(apis.RequireAuth("users"))

	// Owner-only token mint/rotate endpoint (stays off MCP allowlist).
	e.Router.POST(prefix+"/wake-token", func(re *core.RequestEvent) error {
		re.Response.Header().Set("Cache-Control", "no-store")
		var body struct {
			Rotate bool     `json:"rotate"`
			Topics []string `json:"topics"`
		}
		if re.Request.Body != nil {
			dec := json.NewDecoder(io.LimitReader(re.Request.Body, 4096))
			if err := dec.Decode(&body); err != nil && !errors.Is(err, io.EOF) {
				return re.JSON(http.StatusBadRequest, map[string]any{"message": "invalid JSON body"})
			}
		}
		token, cleanTopics, err := b.MintToken(body.Rotate, body.Topics)
		if err != nil {
			return re.JSON(http.StatusBadRequest, map[string]any{"message": err.Error()})
		}
		topicForStats := ""
		if len(cleanTopics) == 1 {
			topicForStats = cleanTopics[0]
		}
		qid, seq, subs := b.Stats(topicForStats)
		return re.JSON(http.StatusOK, map[string]any{
			"token":       token,
			"wake_path":   PublicPath,
			"wake_host":   b.wakeHost(),
			"mode":        b.mode(),
			"rotatable":   !b.secretIsExternal(),
			"topics":      cleanTopics,
			"queue_id":    qid,
			"seq":         seq,
			"subscribers": subs,
		})
	}).Bind(apis.RequireAuth("users"))

	// Owner-only diagnostic doorbell ring (optionally scoped to one topic).
	e.Router.POST(prefix+"/wake-test", func(re *core.RequestEvent) error {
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
		topic := strings.TrimSpace(body.Topic)
		if topic != "" && !topicPattern.MatchString(topic) {
			return re.JSON(http.StatusBadRequest, map[string]any{"message": "invalid wake topic"})
		}
		seq := b.Ring(topic)
		qid, _, subs := b.Stats(topic)
		return re.JSON(http.StatusOK, map[string]any{
			"queue_id":    qid,
			"seq":         seq,
			"topic":       topic,
			"subscribers": subs,
		})
	}).Bind(apis.RequireAuth("users"))

	// Self-authenticated SSE doorbell endpoint (HMAC wake token in X-Drop-Wake-Token).
	e.Router.GET(PublicPath, func(re *core.RequestEvent) error {
		if b.cfg.IsCustomDomain != nil && b.cfg.IsCustomDomain(re.Request) {
			return re.NotFoundError("Not found.", nil)
		}
		return b.ServeSSE(re.Response, re.Request)
	})

	return nil
}

// ServeSSE authenticates the pcw1.* bearer token and streams SSE doorbell events.
func (b *Broker) ServeSSE(w http.ResponseWriter, r *http.Request) error {
	token := ExtractBearer(r)
	payload, ok := b.VerifyToken(token)
	if token == "" || !ok {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"invalid wake token"}`))
		return nil
	}
	topics, err := resolveTopics(payload.Topics, r.URL.Query()["topics"])
	if err != nil {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		raw, _ := json.Marshal(map[string]any{"message": err.Error()})
		_, _ = w.Write(raw)
		return nil
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return nil
	}

	lastID := r.Header.Get("Last-Event-ID")
	if lastID == "" {
		lastID = r.URL.Query().Get("last_event_id")
	}

	b.mu.Lock()
	if len(b.subs) >= MaxSubscribers {
		b.mu.Unlock()
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "too many wake subscribers", http.StatusTooManyRequests)
		return nil
	}
	b.nextSub++
	subID := b.nextSub
	sub := &subscriber{
		ch:     make(chan Event, 16),
		topics: topics,
	}
	b.subs[subID] = sub

	qid := b.queueID
	curSeq := b.seq
	var replay []Event
	needResync := false
	if lastID != "" {
		prevQID, prevSeq, valid := parseLastEventID(lastID)
		if !valid || prevQID != qid || prevSeq > curSeq {
			needResync = true
		} else if prevSeq < curSeq {
			if len(b.ring) == 0 || prevSeq+1 < b.ring[0].Seq {
				needResync = true
			} else {
				for _, ev := range b.ring {
					if ev.Seq > prevSeq && sub.matches(ev.Topic) {
						replay = append(replay, ev)
					}
				}
			}
		}
	}
	b.mu.Unlock()

	defer func() {
		b.mu.Lock()
		delete(b.subs, subID)
		b.mu.Unlock()
	}()

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	writeEvent := func(name string, seq uint64, topic string) error {
		body := map[string]any{"queue_id": qid, "seq": seq}
		if topic != "" {
			body["topic"] = topic
		}
		data, _ := json.Marshal(body)
		if _, err := fmt.Fprintf(w, "id: %s:%d\nevent: %s\ndata: %s\n\n", qid, seq, name, data); err != nil {
			return err
		}
		flusher.Flush()
		return nil
	}

	if needResync {
		if err := writeEvent("resync", curSeq, ""); err != nil {
			return nil
		}
	} else if len(replay) > 0 {
		for _, ev := range replay {
			if err := writeEvent("wake", ev.Seq, ev.Topic); err != nil {
				return nil
			}
		}
	} else {
		if _, err := fmt.Fprintf(w, ": connected %s:%d\n\n", qid, curSeq); err != nil {
			return nil
		}
		flusher.Flush()
	}

	ticker := time.NewTicker(b.keepalive)
	defer ticker.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return nil
		case ev := <-sub.ch:
			if err := writeEvent("wake", ev.Seq, ev.Topic); err != nil {
				return nil
			}
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return nil
			}
			flusher.Flush()
		}
	}
}
