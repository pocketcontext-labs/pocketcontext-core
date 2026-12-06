package appserver

import (
	"runtime/debug"
	"strings"
	"testing"
)

// TestNoJSVMorGojaLinked ensures the Goja JavaScript VM and PocketBase's jsvm
// plugin are never pulled back into core or any application built on it.
func TestNoJSVMorGojaLinked(t *testing.T) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Skip("build info unavailable")
	}
	for _, dep := range info.Deps {
		if strings.Contains(dep.Path, "dop251/goja") || strings.Contains(dep.Path, "plugins/jsvm") {
			t.Fatalf("forbidden JSVM dependency linked: %s@%s", dep.Path, dep.Version)
		}
	}
}
