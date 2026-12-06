package appserver

import (
	"ganigeorgiev.com/pocketbase/pocketbase/apis"
	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/hook"
)

const (
	accountAccessServeHookID    = "appserverAccountAccessServe"
	accountAccessRequestHookID  = "appserverAccountAccessRequest"
	accountAccessCreateHookID   = "appserverAccountAccessCreate"
	accountAccessDeleteHookID   = "appserverAccountAccessDelete"
	accountAccessRealtimeHookID = "appserverAccountAccessRealtime"
)

// RegisterAccountAccess attaches the server's native Go account access guards:
//   - invalid or expired bearer tokens fail with 401 instead of becoming anonymous
//   - single-account runtimes refuse a second account and any account deletion
//   - several-account runtimes allow pruning unverified accounts but refuse deleting verified ones
//   - realtime subscriptions require an authenticated client (PB_CONNECT aside)
//
// It is idempotent (fixed hook IDs) so ServeContext and test harnesses can both call it safely.
func (rt *Runtime) RegisterAccountAccess(app core.App) {
	app.OnServe().Bind(&hook.Handler[*core.ServeEvent]{
		Id: accountAccessServeHookID,
		Func: func(e *core.ServeEvent) error {
			e.Router.Bind(&hook.Handler[*core.RequestEvent]{
				Id:       accountAccessRequestHookID,
				Priority: apis.DefaultLoadAuthTokenMiddlewarePriority + 1,
				Func: func(re *core.RequestEvent) error {
					if re.Auth == nil && re.Request.Header.Get("Authorization") != "" {
						return re.UnauthorizedError("The session is invalid or expired.", nil)
					}
					return re.Next()
				},
			})
			return e.Next()
		},
	})

	app.OnRecordCreate("users").Bind(&hook.Handler[*core.RecordEvent]{
		Id: accountAccessCreateHookID,
		Func: func(e *core.RecordEvent) error {
			if rt.cfg.Policy.Accounts == AccountsSingle {
				existing, err := e.App.FindRecordsByFilter("users", "id != ''", "", 1, 0)
				if err != nil {
					return err
				}
				if len(existing) > 0 {
					return apis.NewBadRequestError(
						"This project already has its account; "+rt.cfg.Identity.DisplayName+" has exactly one.",
						nil,
					)
				}
			}
			return e.Next()
		},
	})

	app.OnRecordDelete("users").Bind(&hook.Handler[*core.RecordEvent]{
		Id: accountAccessDeleteHookID,
		Func: func(e *core.RecordEvent) error {
			if rt.cfg.Policy.Accounts == AccountsSingle {
				return apis.NewForbiddenError("The project's account cannot be deleted.", nil)
			}
			if e.Record != nil && e.Record.Verified() {
				return apis.NewForbiddenError("An account that has signed in cannot be deleted.", nil)
			}
			return e.Next()
		},
	})

	app.OnRealtimeMessageSend().Bind(&hook.Handler[*core.RealtimeMessageEvent]{
		Id: accountAccessRealtimeHookID,
		Func: func(e *core.RealtimeMessageEvent) error {
			if e.Message.Name == "PB_CONNECT" {
				return e.Next()
			}
			if e.Client.Get("auth") == nil {
				return nil
			}
			return e.Next()
		},
	})
}
