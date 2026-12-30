package module

import (
	"reflect"
	"testing"
)

func TestResolveSelectionIndependentModules(t *testing.T) {
	// Independent solo base does NOT pull in any other module.
	got, err := ResolveSelection([]string{Base}, "", nil)
	if err != nil {
		t.Fatalf("solo base: %v", err)
	}
	if !reflect.DeepEqual(got, []string{Base}) {
		t.Fatalf("got %v, want [base]", got)
	}

	// Independent solo security, solo proxy, solo ingress all work alone.
	for _, solo := range []string{Security, Proxy, Ingress, Monitor} {
		got, err = ResolveSelection([]string{solo}, "", nil)
		if err != nil || !reflect.DeepEqual(got, []string{solo}) {
			t.Fatalf("solo %s: got %v err=%v", solo, got, err)
		}
	}

	// Combined all 5 modules sort deterministically: base -> security -> proxy -> monitor -> ingress.
	got, err = ResolveSelection(nil, "ingress,mon,proxy,security,base", nil)
	if err != nil {
		t.Fatalf("all 5 modules: %v", err)
	}
	wantAll := []string{Base, Security, Proxy, Monitor, Ingress}
	if !reflect.DeepEqual(got, wantAll) {
		t.Fatalf("got %v, want %v", got, wantAll)
	}

	// Arbitrary subset without base (e.g. proxy + ingress) works independently.
	got, err = ResolveSelection(nil, "ingress,proxy", nil)
	if err != nil || !reflect.DeepEqual(got, []string{Proxy, Ingress}) {
		t.Fatalf("ingress+proxy: got %v err=%v", got, err)
	}

	// Fallback when nodeModules is unset defaults to monitor for v0.1.0 compatibility.
	got, err = ResolveSelection(nil, "", nil)
	if err != nil || !reflect.DeepEqual(got, []string{Monitor}) {
		t.Fatalf("fallback: got %v err=%v", got, err)
	}

	// Unknown module fails fast.
	if _, err := ResolveSelection(nil, "unknown", nil); err == nil {
		t.Fatal("expected unknown module to return error")
	}
}
