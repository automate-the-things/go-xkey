package gui

import (
	"reflect"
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
