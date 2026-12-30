package module

import (
	"reflect"
	"testing"
)

func TestResolveSelectionIndependentModules(t *testing.T) {
	// Independent solo base does NOT pull in monitor.
	got, err := ResolveSelection([]string{Base}, "", nil)
	if err != nil {
		t.Fatalf("solo base: %v", err)
	}
	if !reflect.DeepEqual(got, []string{Base}) {
		t.Fatalf("got %v, want [base]", got)
	}

	// Independent solo monitor does NOT pull in base.
	got, err = ResolveSelection([]string{Monitor}, "", nil)
	if err != nil {
		t.Fatalf("solo monitor: %v", err)
	}
	if !reflect.DeepEqual(got, []string{Monitor}) {
		t.Fatalf("got %v, want [monitor]", got)
	}

	// Combined modules sort deterministically (base before monitor), with alias support.
	got, err = ResolveSelection(nil, "mon,base", nil)
	if err != nil {
		t.Fatalf("combined mon,base: %v", err)
	}
	if !reflect.DeepEqual(got, []string{Base, Monitor}) {
		t.Fatalf("got %v, want [base monitor]", got)
	}

	// Fallback when nodeModules is unset defaults to monitor for v0.1.0 compatibility.
	got, err = ResolveSelection(nil, "", nil)
	if err != nil {
		t.Fatalf("fallback: %v", err)
	}
	if !reflect.DeepEqual(got, []string{Monitor}) {
		t.Fatalf("got %v, want [monitor]", got)
	}

	// Unimplemented future modules fail fast with a clear message.
	if _, err := ResolveSelection(nil, "ingress", nil); err == nil {
		t.Fatal("expected unimplemented module ingress to return error")
	}

	// Unknown module fails fast.
	if _, err := ResolveSelection(nil, "unknown", nil); err == nil {
		t.Fatal("expected unknown module to return error")
	}
}
