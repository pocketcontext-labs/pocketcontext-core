package appserver

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

// TestServerOptions selects the real request path to compose for a test.
type TestServerOptions struct {
	Domain            string
	AdditionalDomains []string
	PublicOnlyDomains []string
	Cache             string // private directory for OAuth state; required with MCPHandler
	Hosted       bool
	MCP          bool
	HostedConfig *HostedConfig
	HostedProxy  *HostedProxy     // trusted proxy of the hosted public handler; requires Hosted
	ReaderDir    string           // serve this built reader when not empty
	MCPHandler   http.Handler     // enable OAuth-protected MCP when set
	Clock        func() time.Time // hosted rate limit clock when set; nil means real time
}

// TestServer is the server's own request path built around an application's
// bootstrapped app, for that application's tests. It lets an application assert
// its policy against the real local routes and public handler instead of a copy
// of them. It holds no credentials of its own and opens no listener until
// StartTLS is called.
type TestServer struct {
	rt      *Runtime
	project *Project
	local   *localRoutes
	router  http.Handler
	public  http.Handler
}

// NewTestServer composes the local routes, reader and public handler around app.
func (rt *Runtime) NewTestServer(app core.App, opts TestServerOptions) (*TestServer, error) {
	if opts.Domain == "" {
		return nil, errors.New("test server needs a domain")
	}
	if opts.Hosted && !rt.cfg.Policy.Hosted.configured() {
		return nil, errNoHostedMode
	}
	if opts.HostedProxy != nil {
		if !opts.Hosted {
			return nil, errors.New("a hosted proxy requires a hosted test server")
		}
		if err := opts.HostedProxy.Validate(); err != nil {
			return nil, err
		}
	}
	if len(opts.AdditionalDomains) > 0 && !opts.Hosted {
		return nil, errors.New("additional domains require a hosted test server")
	}
	if len(opts.PublicOnlyDomains) > 0 && !opts.Hosted {
		return nil, errors.New("public-only domains require a hosted test server")
	}
	additionalDomains, publicOnlyDomains, err := validateHostedDomains(opts.Domain, opts.AdditionalDomains, opts.PublicOnlyDomains)
	if err != nil {
		return nil, err
	}
	p := &Project{rt: rt, Cache: opts.Cache, Config: ProjectConfig{Port: rt.cfg.Identity.DefaultPort, Instance: "synthetic-test"}}
	rt.RegisterAccountAccess(app)
	if opts.Hosted {
		if err := configureHosted(rt, app, opts.Domain, opts.HostedConfig, false); err != nil {
			return nil, err
		}
	}
	router, err := apis.NewRouter(app)
	if err != nil {
		return nil, err
	}
	local := &localRoutes{p: p, hosted: opts.Hosted, mcp: opts.MCP, publicURL: "https://" + opts.Domain, clock: opts.Clock}
	for _, extra := range additionalDomains {
		local.additionalPublicURLs = append(local.additionalPublicURLs, "https://"+extra)
	}
	for _, extra := range publicOnlyDomains {
		local.publicOnlyURLs = append(local.publicOnlyURLs, "https://"+extra)
	}
	local.codeOnly = opts.Hosted && opts.HostedConfig.SendSignInCode != nil
	event := &core.ServeEvent{App: app, Router: router}
	if opts.Hosted {
		if err := local.registerIdentityLogin(event, opts.HostedConfig); err != nil {
			return nil, err
		}
	}
	if err := local.register(event); err != nil {
		return nil, err
	}
	if opts.ReaderDir != "" {
		registerReader(event, opts.ReaderDir, p.rt.cfg.Policy.ReaderFramesSelf)
	}
	if err := app.OnServe().Trigger(event); err != nil {
		return nil, err
	}
	raw, err := router.BuildMux()
	if err != nil {
		return nil, err
	}
	var oauth *mcpOAuth
	if opts.MCPHandler != nil {
		if oauth, err = newMCPOAuth(app, p, opts.Domain, opts.MCPHandler, additionalDomains...); err != nil {
			return nil, err
		}
		oauth.hosted = opts.Hosted
	}
	identityLoginPath := ""
	if opts.HostedConfig != nil && opts.HostedConfig.IdentityLogin != nil {
		identityLoginPath = opts.HostedConfig.IdentityLoginPath
	}
	public := newPublicHandler(rt, app, opts.Domain, raw, publicHandlerOptions{hosted: opts.Hosted, proxy: opts.HostedProxy, identityLoginPath: identityLoginPath, additionalDomains: additionalDomains, publicOnlyDomains: publicOnlyDomains}, oauth)
	return &TestServer{rt: rt, project: p, local: local, router: raw, public: public}, nil
}

// Project returns the test server's synthetic project.
func (s *TestServer) Project() *Project { return s.project }

// Router returns the unfiltered router, as public requests reach it after the
// public handler has passed them.
func (s *TestServer) Router() http.Handler { return s.router }

// Public returns the public handler that the server exposes.
func (s *TestServer) Public() http.Handler { return s.public }

// MarkPublic records that a request arrived through the public listener, as the
// public handler does before forwarding it.
func (s *TestServer) MarkPublic(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), publicContextKey{}, true))
}

// IssueCode issues a single-use sign-in code for a user of the test server.
func (s *TestServer) IssueCode(user string, ttl time.Duration) (string, error) {
	code, _ := s.local.codes.issue(user, ttl)
	return code, nil
}

// StartTLS serves the public handler on loopback HTTPS with the given
// certificates and returns its address and a stop function.
func (s *TestServer) StartTLS(ctx context.Context, domain string, config *tls.Config) (address string, shutdown func(context.Context) error, err error) {
	failures := make(chan error, 2)
	servers, err := startPublicListeners(ctx, s.public, publicHTTPHandler(domain, func(h http.Handler) http.Handler { return h }), config, "127.0.0.1:0", "127.0.0.1:0", failures)
	if err != nil {
		return "", nil, err
	}
	return servers.tlsListener.Addr().String(), func(stop context.Context) error {
		defer servers.close()
		return servers.shutdown(stop)
	}, nil
}
