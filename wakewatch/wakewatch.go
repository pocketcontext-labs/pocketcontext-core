// Package wakewatch implements a generic zero-polling SSE doorbell watcher
// client for wake_stream_v1 endpoints and dispatches local agent runners
// (claude, codex, agy, tmux, exec) when a doorbell rings.
package wakewatch

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// WakePath is the canonical wake_stream_v1 SSE doorbell path.
const WakePath = "/.well-known/drop/wake"

// DoorbellEvent is one parsed SSE event received from the doorbell stream.
type DoorbellEvent struct {
	Event   string `json:"event"` // "wake" or "resync"
	ID      string `json:"id,omitempty"`
	QueueID string `json:"queue_id,omitempty"`
	Seq     uint64 `json:"seq,omitempty"`
	Topic   string `json:"topic,omitempty"`
}

// Target configures how a wake event invokes the local agent or command.
type Target struct {
	Runner          string // claude, codex, agy, tmux, exec
	Cmd             string // shell command template for runner=exec
	Cwd             string // working directory
	MCPServer       string // MCP server name hint / headless tool allowlist
	AllowAll        bool   // skip interactive tool approval in headless runners
	CodexThread     string // persistent codex thread ID/name (codex queue --resume)
	TmuxTarget      string // tmux target pane for runner=tmux
	AgyProject      string // --project for agy CLI
	AgyConversation string // --resume conversation ID for agy CLI
	AgyMode         string // --mode for agy CLI (e.g. auto)
}

// Options configures a zero-polling watch loop.
type Options struct {
	BaseURL     string
	WakeToken   string
	Topics      []string
	HTTPClient  *http.Client
	Target      Target
	BuildPrompt func(ev DoorbellEvent) string
	DryRun      bool
	Once        bool
	Out         io.Writer
	EnvPrefix   string // e.g. "MYAPP" -> sets <EnvPrefix>_WAKE_* env vars
}

// NormalizeURL accepts either a canonical https:// origin or a loopback
// http://127.0.0.1:PORT / http://localhost:PORT origin.
func NormalizeURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return "", errors.New("--url for watch must be https://HOST or http://127.0.0.1:PORT")
	}
	if u.Path != "" && u.Path != "/" {
		return "", errors.New("--url for watch must be an origin without a path")
	}
	host := strings.ToLower(u.Hostname())
	switch u.Scheme {
	case "https":
		if port := u.Port(); port != "" {
			n, err := strconv.Atoi(port)
			if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
				return "", errors.New("invalid port in --url")
			}
			return "https://" + host + ":" + port, nil
		}
		return "https://" + host, nil
	case "http":
		if host != "127.0.0.1" && host != "localhost" {
			return "", errors.New("http:// --url is allowed only for 127.0.0.1 or localhost")
		}
		port := u.Port()
		if port == "" {
			return "", errors.New("http:// loopback --url requires an explicit port")
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return "", errors.New("invalid port in --url")
		}
		return "http://" + host + ":" + port, nil
	default:
		return "", errors.New("--url for watch must be https://HOST or http://127.0.0.1:PORT")
	}
}

// ValidateTarget verifies runner configuration before opening the stream.
func ValidateTarget(t Target) error {
	switch t.Runner {
	case "claude", "codex", "agy":
		return nil
	case "exec":
		if strings.TrimSpace(t.Cmd) == "" {
			return errors.New("--runner exec requires --cmd COMMAND")
		}
		return nil
	case "tmux":
		if strings.TrimSpace(t.TmuxTarget) == "" {
			return errors.New("--runner tmux requires --tmux-target PANE")
		}
		return nil
	default:
		return fmt.Errorf("unknown --runner %q (use claude, codex, agy, tmux, or exec)", t.Runner)
	}
}

type authFatalError struct{ err error }

func (e authFatalError) Error() string { return e.err.Error() }
func (e authFatalError) Unwrap() error { return e.err }

// Run connects to BaseURL/.well-known/drop/wake and dispatches Target on every
// wake or resync event until ctx is cancelled (or once if opts.Once is true).
func Run(ctx context.Context, opts Options) error {
	if strings.TrimSpace(opts.BaseURL) == "" {
		return errors.New("watch requires a base URL")
	}
	if strings.TrimSpace(opts.WakeToken) == "" {
		return errors.New("watch requires a wake token")
	}
	if opts.Target.Runner == "" {
		opts.Target.Runner = "claude"
	}
	if err := ValidateTarget(opts.Target); err != nil {
		return err
	}
	if opts.Out == nil {
		opts.Out = os.Stdout
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{
			Timeout: 0,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	d := &dispatcher{opts: opts}
	defer d.wait()

	streamURL := strings.TrimRight(opts.BaseURL, "/") + WakePath
	if len(opts.Topics) > 0 {
		q := url.Values{}
		q.Set("topics", strings.Join(opts.Topics, ","))
		streamURL += "?" + q.Encode()
	}

	fmt.Fprintf(opts.Out, "[watch] connecting to %s (runner=%s)\n", streamURL, opts.Target.Runner)

	lastEventID := ""
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return nil
		}
		gotEvent, nextLastID, err := streamOnce(ctx, opts.HTTPClient, streamURL, opts.WakeToken, lastEventID, opts.Once, func(ev DoorbellEvent) {
			fmt.Fprintf(opts.Out, "[watch] %s seq=%d topic=%q\n", ev.Event, ev.Seq, ev.Topic)
			d.enqueue(ctx, ev)
		})
		if nextLastID != "" {
			lastEventID = nextLastID
		}
		if opts.Once && gotEvent {
			d.wait()
			return nil
		}
		if ctx.Err() != nil {
			return nil
		}
		var fatal authFatalError
		if errors.As(err, &fatal) {
			return fatal.err
		}
		if err != nil {
			fmt.Fprintf(opts.Out, "[watch] stream disconnected (%v); reconnecting in %s\n", err, backoff)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
		}
	}
}

func streamOnce(
	ctx context.Context,
	client *http.Client,
	streamURL, token, lastEventID string,
	once bool,
	onEvent func(DoorbellEvent),
) (gotEvent bool, latestID string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, streamURL, nil)
	if err != nil {
		return false, lastEventID, err
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("X-Drop-Wake-Token", token)
	if lastEventID != "" {
		req.Header.Set("Last-Event-ID", lastEventID)
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, lastEventID, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return false, lastEventID, authFatalError{err: fmt.Errorf("wake stream HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))}
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return false, lastEventID, fmt.Errorf("wake stream HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 16*1024), 256*1024)

	var (
		evName string
		evID   string
		data   strings.Builder
	)
	flush := func() {
		if data.Len() == 0 && evName == "" {
			return
		}
		name := evName
		if name == "" {
			name = "message"
		}
		rawData := strings.TrimSpace(data.String())
		ev := DoorbellEvent{Event: name, ID: evID}
		if rawData != "" {
			_ = json.Unmarshal([]byte(rawData), &ev)
		}
		if evID != "" {
			latestID = evID
		}
		if name == "wake" || name == "resync" {
			gotEvent = true
			onEvent(ev)
		}
		evName = ""
		evID = ""
		data.Reset()
	}

	latestID = lastEventID
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			flush()
			if once && gotEvent {
				return true, latestID, nil
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			// Comment / keepalive / connected marker.
			continue
		}
		field, val, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		if strings.HasPrefix(val, " ") {
			val = val[1:]
		}
		switch field {
		case "event":
			evName = val
		case "id":
			evID = val
		case "data":
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(val)
		}
	}
	if err := scanner.Err(); err != nil {
		return gotEvent, latestID, err
	}
	return gotEvent, latestID, io.EOF
}

// dispatcher serializes runner executions and coalesces bursts so a spike of
// wake rings triggers at most one trailing catch-up run instead of overlapping
// agent invocations.
type dispatcher struct {
	opts Options

	mu      sync.Mutex
	running bool
	pending *DoorbellEvent
	wg      sync.WaitGroup
}

func (d *dispatcher) enqueue(ctx context.Context, ev DoorbellEvent) {
	d.mu.Lock()
	if d.running {
		evCopy := ev
		d.pending = &evCopy
		d.mu.Unlock()
		return
	}
	d.running = true
	d.wg.Add(1)
	d.mu.Unlock()

	go d.runLoop(ctx, ev)
}

func (d *dispatcher) wait() {
	d.wg.Wait()
}

func (d *dispatcher) runLoop(ctx context.Context, first DoorbellEvent) {
	defer d.wg.Done()
	cur := first
	for {
		d.execute(ctx, cur)
		d.mu.Lock()
		if d.pending == nil || ctx.Err() != nil {
			d.running = false
			d.pending = nil
			d.mu.Unlock()
			return
		}
		cur = *d.pending
		d.pending = nil
		d.mu.Unlock()
	}
}

func (d *dispatcher) execute(ctx context.Context, ev DoorbellEvent) {
	prompt := ""
	if d.opts.BuildPrompt != nil {
		prompt = d.opts.BuildPrompt(ev)
	} else {
		prompt = fmt.Sprintf("A wake event arrived from %s (topic=%q, seq=%d). Check for new items via MCP and handle them.", d.opts.BaseURL, ev.Topic, ev.Seq)
	}

	if d.opts.DryRun {
		fmt.Fprintf(d.opts.Out, "[watch][dry-run] runner=%s topic=%q prompt=%q\n", d.opts.Target.Runner, ev.Topic, prompt)
		return
	}

	t := d.opts.Target
	var cmd *exec.Cmd
	switch t.Runner {
	case "claude":
		args := []string{"-p", prompt}
		if t.AllowAll {
			args = append(args, "--dangerously-skip-permissions")
		} else if t.MCPServer != "" {
			args = append(args, "--allowedTools", "mcp__"+t.MCPServer+"__*")
		}
		cmd = exec.CommandContext(ctx, "claude", args...)
	case "codex":
		if strings.TrimSpace(t.CodexThread) != "" {
			cmd = exec.CommandContext(ctx, "codex", "queue", "--resume", strings.TrimSpace(t.CodexThread), prompt)
		} else {
			args := []string{"exec"}
			if t.AllowAll {
				args = append(args, "--full-auto")
			}
			args = append(args, prompt)
			cmd = exec.CommandContext(ctx, "codex", args...)
		}
	case "agy":
		args := []string{"-p", prompt}
		if t.AgyProject != "" {
			args = append(args, "--project", t.AgyProject)
		}
		if t.AgyConversation != "" {
			args = append(args, "--resume", t.AgyConversation)
		}
		if t.AgyMode != "" {
			args = append(args, "--mode", t.AgyMode)
		}
		if t.AllowAll {
			args = append(args, "--dangerously-skip-permissions")
		}
		cmd = exec.CommandContext(ctx, "agy", args...)
	case "tmux":
		// Send prompt text cleanly into the target tmux pane followed by Enter.
		cleanPrompt := strings.ReplaceAll(prompt, "\n", " ")
		send := exec.CommandContext(ctx, "tmux", "send-keys", "-t", t.TmuxTarget, "-l", cleanPrompt)
		if err := send.Run(); err != nil {
			fmt.Fprintf(d.opts.Out, "[watch] tmux send-keys error: %v\n", err)
			return
		}
		cmd = exec.CommandContext(ctx, "tmux", "send-keys", "-t", t.TmuxTarget, "Enter")
	case "exec":
		if runtime.GOOS == "windows" {
			cmd = exec.CommandContext(ctx, "cmd", "/C", t.Cmd)
		} else {
			cmd = exec.CommandContext(ctx, "sh", "-c", t.Cmd)
		}
	default:
		return
	}

	if t.Cwd != "" {
		cmd.Dir = t.Cwd
	}
	prefix := strings.TrimSpace(d.opts.EnvPrefix)
	if prefix == "" {
		prefix = "APP"
	}
	cmd.Env = append(os.Environ(),
		"WAKE_URL="+d.opts.BaseURL,
		"WAKE_TOPIC="+ev.Topic,
		"WAKE_SEQ="+strconv.FormatUint(ev.Seq, 10),
		"WAKE_EVENT="+ev.Event,
		"WAKE_PROMPT="+prompt,
		prefix+"_WAKE_URL="+d.opts.BaseURL,
		prefix+"_WAKE_TOPIC="+ev.Topic,
		prefix+"_WAKE_SEQ="+strconv.FormatUint(ev.Seq, 10),
		prefix+"_WAKE_EVENT="+ev.Event,
	)
	cmd.Stdout = d.opts.Out
	cmd.Stderr = d.opts.Out

	if err := cmd.Run(); err != nil {
		fmt.Fprintf(d.opts.Out, "[watch] runner %s exited with error: %v\n", t.Runner, err)
	}
}
