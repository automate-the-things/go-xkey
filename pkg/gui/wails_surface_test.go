package gui

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/automate-the-things/go-xkey/pkg/gui/services"
)

// TestWailsSurface_KeepsGoOnlySeamsOff proves the seams only the Go side
// calls are not methods of a Wails-bound struct. Wails binds every exported
// method of App and of each service to the frontend, so as methods they would
// let the frontend bind its own audit-read identity (SPEC row authz-xkey-uid0)
// or run the auto-unseal start-up.
func TestWailsSurface_KeepsGoOnlySeamsOff(t *testing.T) {
	for _, c := range []struct {
		typ    reflect.Type
		method string
	}{
		{reflect.TypeOf(&App{}), "BindAuditIdentity"},
		{reflect.TypeOf(&services.BarrierService{}), "CompleteAutoUnseal"},
	} {
		if _, ok := c.typ.MethodByName(c.method); ok {
			t.Errorf("%s.%s is bound to the Wails frontend; make it a package function", c.typ.Elem().Name(), c.method)
		}
	}
}

// TestWailsSurface_NoTenantService proves the window cannot manage the tenants
// of a server: no service of App has one of the four tenant calls, and the
// generated frontend bindings export none. Tenants are managed on the server,
// with `xkmsctl tenant` and its console.
func TestWailsSurface_NoTenantService(t *testing.T) {
	calls := []string{"CreateTenant", "GetTenant", "ListTenants", "DeleteTenant"}

	app := reflect.TypeOf(App{})
	for i := range app.NumField() {
		field := app.Field(i)
		for _, call := range calls {
			if _, ok := field.Type.MethodByName(call); ok {
				t.Errorf("App.%s has the tenant call %s", field.Name, call)
			}
		}
	}

	bindings, err := filepath.Glob(filepath.Join("..", "..", "frontend", "wailsjs", "go", "*", "*.d.ts"))
	if err != nil {
		t.Fatal(err)
	}
	if len(bindings) == 0 {
		t.Fatal("no generated frontend bindings found")
	}
	for _, path := range bindings {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, call := range calls {
			if strings.Contains(string(src), "export function "+call+"(") {
				t.Errorf("%s exports the tenant call %s", path, call)
			}
		}
	}
}
