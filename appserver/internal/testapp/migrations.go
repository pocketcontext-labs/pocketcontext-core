package testapp

import (
	"errors"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
	"ganigeorgiev.com/pocketbase/pocketbase/tools/types"
)

func init() {
	core.AppMigrations.Register(func(app core.App) error {
		users, err := app.FindCollectionByNameOrId("users")
		if err != nil {
			return err
		}
		users.ListRule = nil
		users.ViewRule = types.Pointer("id = @request.auth.id")
		users.CreateRule = nil
		users.UpdateRule = nil
		users.DeleteRule = nil
		users.ManageRule = nil
		users.AuthRule = types.Pointer("")
		users.PasswordAuth.Enabled = true
		users.PasswordAuth.IdentityFields = []string{"email"}
		users.OAuth2.Enabled = false
		users.OTP.Enabled = false
		users.MFA.Enabled = false
		users.AuthToken.Duration = 604800
		users.AuthAlert.Enabled = false
		return app.Save(users)
	}, func(app core.App) error {
		return errors.New("Account policy rollback requires a deliberate backup restore.")
	}, "1810000000_users.js")

	core.AppMigrations.Register(func(app core.App) error {
		signedIn := "@request.auth.id != '' && @request.auth.collectionName = 'users'"
		col := core.NewBaseCollection("greetings")
		col.ListRule = types.Pointer(signedIn)
		col.ViewRule = types.Pointer(signedIn)
		col.CreateRule = types.Pointer(signedIn)
		col.UpdateRule = types.Pointer(signedIn)
		col.DeleteRule = types.Pointer(signedIn)
		col.Fields.Add(
			&core.TextField{Name: "message", Required: true, Max: 500},
			&core.AutodateField{Name: "created", OnCreate: true},
			&core.AutodateField{Name: "updated", OnCreate: true, OnUpdate: true},
		)
		col.AddIndex("idx_greetings_created", false, "created", "")
		return app.Save(col)
	}, func(app core.App) error {
		col, err := app.FindCollectionByNameOrId("greetings")
		if err != nil {
			return err
		}
		return app.Delete(col)
	}, "1810000100_greetings.js")
}
