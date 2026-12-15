package appserver

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"ganigeorgiev.com/pocketbase/dbx"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	_ "ganigeorgiev.com/pocketbase/pocketbase/migrations" // system migrations

	"github.com/pocketcontext-labs/pocketcontext-core/atomicfile"
	"github.com/pocketcontext-labs/pocketcontext-core/database"
	"github.com/pocketcontext-labs/pocketcontext-core/maintenance"
)

// ServeOptions control one foreground server run.
type ServeOptions struct {
	TakeOver       bool
	UIDev          string
	PublicUIDev    bool
	DevHTTPAddress string
	Headless       bool
	TCPOnly        bool
	Port              int
	HTTPSDomain       string
	// AdditionalDomains lists optional extra HTTPS hostnames served alongside
	// HTTPSDomain in hosted mode behind a TLS-terminating proxy (e.g. custom
	// domains). Each entry must pass ValidateHTTPSDomain and be distinct.
	AdditionalDomains []string
	// PublicOnlyDomains lists optional extra hosted HTTPS hostnames accepted by
	// the Host/Origin allowlist for public-facing content only. Unlike
	// AdditionalDomains, core disables MCP, OAuth discovery and endpoints,
	// /bundle/*, /api/bundle/*, /api/context/maintenance, user auth endpoints,
	// hosted identity login, and public UI dev routes on these hosts (returning
	// neutral 404). Each entry must pass ValidateHTTPSDomain and be distinct
	// from HTTPSDomain and AdditionalDomains. Hosted only.
	PublicOnlyDomains []string
	ACMEEmail         string
	MCP            bool
	Hosted         bool
	HostedInit     bool
	HostedRestore  bool
	HostedConfig   *HostedConfig
	// HostedHTTPAddress is where hosted mode serves plain HTTP behind a
	// TLS-terminating proxy: a literal IP and port such as 0.0.0.0:8080 or
	// 127.0.0.1:8098 (ValidateHostedHTTPAddress). Empty keeps ":80". Hosted only.
	HostedHTTPAddress string
	// HostedProxy trusts one client-address header from the proxy's peer
	// networks for per-address rate limits. nil trusts none. Hosted only.
	HostedProxy *HostedProxy
	// MCPHandler builds the protocol adapter around the ordinary authenticated API.
	MCPHandler func(http.Handler) http.Handler
	// Service starts after the HTTP listeners are ready. Its failure stops the
	// server; shutdown cancels and waits for it before draining HTTP and flushing.
	Service func(context.Context) error
}

// Serve runs the server in the foreground until interrupted or stopped.
func Serve(p *Project, opts ServeOptions) error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	return ServeContext(ctx, p, opts)
}

// ServeContext runs one owned foreground server. Cancellation follows the same
// graceful drain and snapshot write-back path as an authenticated stop request.
func ServeContext(parent context.Context, p *Project, opts ServeOptions) (resultErr error) {
	if p != nil && !opts.Hosted {
		if err := CheckLocalProject(p); err != nil {
			return err
		}
	}
	if p != nil && !p.rt.cfg.Policy.AllowPublicUIDev && (opts.PublicUIDev || opts.DevHTTPAddress != "") {
		return errors.New("public UI development is not enabled for this application")
	}
	if err := validatePublicUIDev(opts); err != nil {
		return err
	}
	if err := validateHostedServing(opts); err != nil {
		return err
	}
	if opts.HostedRestore && (!opts.Hosted || opts.HostedInit) {
		return errors.New("--hosted-restore requires --hosted and excludes --hosted-init")
	}
	if opts.HostedInit && !opts.Hosted {
		return errors.New("--hosted-init requires --hosted")
	}
	if opts.Hosted {
		if !p.rt.cfg.Policy.Hosted.configured() {
			return errNoHostedMode
		}
		if !opts.MCP || opts.HTTPSDomain == "" || !opts.Headless || opts.Service != nil || opts.ACMEEmail != "" {
			return errors.New("hosted mode requires --headless --domain --mcp and excludes tunnels and ACME")
		}
		if opts.HostedConfig == nil {
			var err error
			opts.HostedConfig, err = p.rt.HostedConfigFromEnv()
			if err != nil {
				return err
			}
		}
		_, err := os.Stat(p.DB)
		if opts.HostedInit && !errors.Is(err, os.ErrNotExist) {
			return errors.New("hosted initialization requires a new project; existing database will not be overwritten")
		}
		if !opts.HostedInit && err != nil {
			return errors.New("hosted database is missing or inaccessible; initialize a new instance explicitly or restore its backup")
		}
	}
	if opts.MCP && (opts.HTTPSDomain == "" || opts.MCPHandler == nil) {
		return errors.New("MCP requires --domain and the MCP protocol adapter")
	}
	if len(opts.AdditionalDomains) > 0 && !opts.Hosted {
		return errors.New("additional domains require hosted mode")
	}
	if len(opts.PublicOnlyDomains) > 0 && !opts.Hosted {
		return errors.New("public-only domains require hosted mode")
	}
	if opts.HTTPSDomain != "" {
		if err := ValidateHTTPSDomain(opts.HTTPSDomain); err != nil {
			return err
		}
		extra, publicOnly, err := validateHostedDomains(opts.HTTPSDomain, opts.AdditionalDomains, opts.PublicOnlyDomains)
		if err != nil {
			return err
		}
		opts.AdditionalDomains = extra
		opts.PublicOnlyDomains = publicOnly
		if !opts.Headless || (opts.UIDev != "" && !opts.PublicUIDev) || opts.TCPOnly || opts.Port != 0 {
			return errors.New("public HTTPS requires headless mode without TCP-only or port overrides; UI development requires --public-ui-dev")
		}
	}

	if err := parent.Err(); err != nil {
		return err
	}
	if err := os.MkdirAll(p.Cache, 0700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(p.Cache, "server.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := lockFile(lock); err != nil {
		return fmt.Errorf("a %s server for this database is already running on this computer", p.rt.cfg.Identity.DisplayName)
	}
	if opts.TCPOnly {
		if err := removeStaleSocket(p); err != nil {
			return err
		}
	}
	if _, err := os.Stat(p.ConfigPath); errors.Is(err, os.ErrNotExist) {
		if err := p.SaveConfig(); err != nil {
			return err
		}
	}
	if err := p.EnsureInstance(); err != nil {
		return err
	}
	if opts.Hosted {
		p.LeaseHost = "hosted-" + p.Config.Instance
	}
	if err := claimLease(p, opts.TakeOver); err != nil {
		return err
	}
	defer releaseLease(p)
	if opts.Port != 0 {
		if opts.Port < 1024 || opts.Port > 65535 {
			return errors.New("port must be 1024-65535")
		}
		p.Config.Port = opts.Port
	}
	var devUI *uiDevProxy
	if opts.UIDev != "" {
		var err error
		devUI, err = newUIDevProxy(opts.UIDev, p)
		if err == nil && opts.PublicUIDev {
			devUI.allowPublic(opts.HTTPSDomain, opts.AdditionalDomains...)
		}
		if err != nil {
			return err
		}
	}
	if opts.Port != 0 {
		if err := p.SaveConfig(); err != nil {
			return err
		}
	}
	store := &Store{p: p}
	if err := store.Open(); err != nil {
		return err
	}
	// Refuse a database from an earlier release before PocketBase opens it, so
	// no migration runs and nothing is written back.
	if _, err := os.Stat(store.livePath()); err == nil {
		if err := checkDatabase(p.rt, store.livePath(), p.DB); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	hooks := p.rt.cfg.Hooks
	if hooks.AfterDatabaseCheck != nil {
		if err := hooks.AfterDatabaseCheck(p, store); err != nil {
			return err
		}
	}
	readerFS, err := fs.Sub(p.rt.cfg.Assets, "ui/dist")
	if err != nil {
		return fmt.Errorf("embedded reader assets: %w", err)
	}
	key := atomicfile.RandomHex(32)
	if err := atomicfile.WriteAtomic(p.KeyFile(), []byte(key), 0600); err != nil {
		return err
	}
	defer os.Remove(p.KeyFile())

	live := p.LiveDir()
	controller, err := database.NewController(live)
	if err != nil {
		return fmt.Errorf("maintenance state: %w", err)
	}
	app := core.NewBaseApp(core.BaseAppConfig{
		// storage/ is created beside the database; the databases live in the cache.
		DataDir:      p.Dir,
		QueryTimeout: core.DefaultQueryTimeout,
		DBConnect: func(path string) (*dbx.DB, error) {
			return controller.Connect(filepath.Join(live, filepath.Base(path)))
		},
	})
	// Plugin resources register their own termination hooks; clearing PocketBase
	// alone does not close those independent resources.
	// Cover bootstrap/serve failures too, and run the hooks at most once.
	appClosed := false
	closeApp := func() error {
		appClosed = true
		terminateErr := app.OnTerminate().Trigger(&core.TerminateEvent{App: app})
		return errors.Join(terminateErr, app.ResetBootstrapState())
	}
	defer func() {
		if !appClosed {
			resultErr = errors.Join(resultErr, closeApp())
		}
	}()
	// PocketBase watches DataDir/.notify to coordinate processes that share one
	// pb_data. Here DataDir is the synced folder and each computer has its own
	// working copy, so the watcher would only leak events between computers.
	const notifyWatcher = "__pbNotifyWatcherSystemHook__"
	app.OnBootstrap().Unbind(notifyWatcher)
	app.OnTerminate().Unbind(notifyWatcher)
	app.OnModelAfterCreateSuccess().Unbind(notifyWatcher)
	app.OnModelAfterUpdateSuccess().Unbind(notifyWatcher)
	app.OnCollectionAfterCreateSuccess().Unbind(notifyWatcher)
	app.OnCollectionAfterUpdateSuccess().Unbind(notifyWatcher)
	app.OnCollectionAfterDeleteSuccess().Unbind(notifyWatcher)
	if hooks.PreRegister != nil {
		if err := hooks.PreRegister(app, p, opts); err != nil {
			return err
		}
	}
	maintenance.Register(app, controller, p.rt.cfg.Policy.Maintenance)
	p.rt.RegisterAccountAccess(app)
	if hooks.Register != nil {
		if err := hooks.Register(app, RegisterContext{LivePath: store.livePath(), Project: p}); err != nil {
			return err
		}
	}

	changed := func(e *core.ModelEvent) error {
		if _, isLog := e.Model.(*core.Log); !isLog {
			store.Changed()
		}
		return e.Next()
	}
	app.OnModelAfterCreateSuccess().BindFunc(changed)
	app.OnModelAfterUpdateSuccess().BindFunc(changed)
	app.OnModelAfterDeleteSuccess().BindFunc(changed)

	before, err := databaseMigrationCount(store.livePath())
	if err != nil {
		return fmt.Errorf("read migration state before bootstrap: %w", err)
	}
	if err := app.Bootstrap(); err != nil {
		return err
	}
	if store.state.Base == nil {
		store.Changed() // a new database must reach the synced folder
	}
	migrations := func() int {
		var n int
		_ = app.DB().NewQuery("SELECT count(*) FROM _migrations").Row(&n)
		return n
	}

	// The product background task starts only after a successful OnServe and is
	// always stopped and awaited before the app closes.
	backgroundCtx, stopProductBackground := context.WithCancel(parent)
	productBackgroundDone := make(chan struct{})
	productBackgroundStarted := false
	defer func() {
		stopProductBackground()
		if productBackgroundStarted {
			<-productBackgroundDone
		}
	}()
	stop := make(chan struct{}, 1)
	local := &localRoutes{p: p, store: store, key: key, stop: stop, uiDev: opts.UIDev, mcp: opts.MCP, hosted: opts.Hosted}
	app.OnServe().BindFunc(func(e *core.ServeEvent) error {
		e.InstallerFunc = nil // accounts are created by the application's init command
		if migrations() != before {
			store.Changed()
		}
		if !opts.Hosted {
			if err := checkLocalAccounts(app, p.rt.cfg.Identity.LocalAccountEmail); err != nil {
				return err
			}
		}
		if opts.Hosted {
			if err := configureHosted(p.rt, app, opts.HTTPSDomain, opts.HostedConfig, opts.HostedInit); err != nil {
				return err
			}
			local.codeOnly = opts.HostedConfig.SendSignInCode != nil
			if err := local.registerIdentityLogin(e, opts.HostedConfig); err != nil {
				return err
			}
			if err := atomicfile.WriteAtomic(filepath.Join(p.Cache, "hosted.json"), []byte(`{"version":1}`), 0600); err != nil {
				return err
			}
			if opts.HostedRestore {
				if err := invalidateHostedRestore(app, p); err != nil {
					return err
				}
			}
		}
		if hooks.OnServeStart != nil {
			if err := hooks.OnServeStart(e, p); err != nil {
				return err
			}
		}
		if err := local.register(e); err != nil {
			return err
		}
		if devUI != nil {
			devUI.register(e)
		} else {
			registerReaderFS(e, readerFS, p.rt.cfg.Policy.ReaderFramesSelf)
		}
		if err := e.Next(); err != nil {
			return err
		}
		pruneOwnerID := ""
		if opts.Hosted && p.rt.cfg.Policy.Accounts == AccountsMulti {
			pruneOwnerID, _ = app.Store().Get(hostedOwnerIDKey).(string)
		}
		if hooks.Background != nil || pruneOwnerID != "" {
			productBackgroundStarted = true
			go func() {
				defer close(productBackgroundDone)
				var wg sync.WaitGroup
				if pruneOwnerID != "" {
					wg.Go(func() { runHostedAccountPruning(backgroundCtx, app, pruneOwnerID) })
				}
				if hooks.Background != nil {
					hooks.Background(backgroundCtx, app)
				}
				wg.Wait()
			}()
		}
		return nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	backgroundDone := make(chan struct{})
	go func() {
		defer close(backgroundDone)
		flush := time.NewTicker(5 * time.Second)
		heartbeat := time.NewTicker(30 * time.Second)
		defer flush.Stop()
		defer heartbeat.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-flush.C:
				if err := store.Flush(3 * time.Second); err != nil {
					log.Printf("write-back: %v", err)
				}
			case <-heartbeat.C:
				_ = writeLease(p)
			}
		}
	}()
	log.Printf("%s %s serving %s", p.rt.cfg.Identity.Command, p.rt.cfg.Version, p.DB)
	serveErr := serveHTTPContext(parent, app, p, opts, stop, local)
	cancel()
	stopProductBackground()
	if productBackgroundStarted {
		<-productBackgroundDone
		productBackgroundStarted = false
	}
	<-backgroundDone
	closeErr := closeApp()
	if err := store.Close(); err != nil {
		log.Printf("final write-back failed: %v", err)
		return errors.Join(serveErr, closeErr, err)
	}
	if err := errors.Join(serveErr, closeErr); err != nil {
		return err
	}
	log.Printf("stopped; %s is up to date", p.DB)
	return nil
}
