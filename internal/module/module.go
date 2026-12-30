package module

import (
	"fmt"
	"sort"
	"strings"
)

const (
	Base     = "base"
	Ingress  = "ingress"
	Proxy    = "proxy"
	Security = "security"
	Monitor  = "monitor"
)

// Spec describes an independent, composable WANDer capability module.
type Spec struct {
	Name        string
	Order       int // Deterministic apply order when multiple independent modules are combined.
	Implemented bool
	Description string
}

var catalog = []Spec{
	{
		Name:        Base,
		Order:       10,
		Implemented: true,
		Description: "Host baseline: SSH port preflight, nftables wander_fw, DOCKER-USER DROP, journald/logrotate, conflict & orphan cleanup, manifest",
	},
	{
		Name:        Ingress,
		Order:       20,
		Implemented: false,
		Description: "Shared 443 SNI ingress router (planned Phase 2)",
	},
	{
		Name:        Proxy,
		Order:       30,
		Implemented: false,
		Description: "Proxy workload module (planned Phase 2)",
	},
	{
		Name:        Security,
		Order:       40,
		Implemented: false,
		Description: "Containerized security / intrusion defense module (planned Phase 2)",
	},
	{
		Name:        Monitor,
		Order:       50,
		Implemented: true,
		Description: "Decentralized monitoring stack: VictoriaMetrics, node_exporter, traffic-exporter, vm-gate, dashboard, optional Caddy",
	},
}

// All returns the full module catalog in canonical apply order.
func All() []Spec {
	out := make([]Spec, len(catalog))
	copy(out, catalog)
	return out
}

// ImplementedNames returns all currently implemented module names in apply order.
func ImplementedNames() []string {
	var out []string
	for _, s := range catalog {
		if s.Implemented {
			out = append(out, s.Name)
		}
	}
	return out
}

// Normalize validates and normalizes a module name.
func Normalize(raw string) (string, error) {
	key := strings.ToLower(strings.TrimSpace(raw))
	switch key {
	case Base:
		return Base, nil
	case Ingress:
		return Ingress, nil
	case Proxy:
		return Proxy, nil
	case Security:
		return Security, nil
	case Monitor, "mon":
		return Monitor, nil
	default:
		return "", fmt.Errorf("unknown module %q (supported: base, monitor; planned: ingress, proxy, security)", raw)
	}
}

// Lookup returns the Spec for a module name.
func Lookup(raw string) (Spec, error) {
	norm, err := Normalize(raw)
	if err != nil {
		return Spec{}, err
	}
	for _, s := range catalog {
		if s.Name == norm {
			return s, nil
		}
	}
	return Spec{}, fmt.Errorf("unknown module %q", raw)
}

// SortAndValidate deduplicates, validates (requiring implemented modules), and sorts
// independent modules into deterministic apply order without adding unselected modules.
func SortAndValidate(names []string) ([]string, error) {
	seen := make(map[string]bool, len(names))
	specs := make([]Spec, 0, len(names))
	for _, raw := range names {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		sp, err := Lookup(trimmed)
		if err != nil {
			return nil, err
		}
		if !sp.Implemented {
			return nil, fmt.Errorf("module %q is not implemented yet in this release (implemented: %s)", sp.Name, strings.Join(ImplementedNames(), ", "))
		}
		if seen[sp.Name] {
			continue
		}
		seen[sp.Name] = true
		specs = append(specs, sp)
	}
	sort.Slice(specs, func(i, j int) bool {
		return specs[i].Order < specs[j].Order
	})
	out := make([]string, len(specs))
	for i, sp := range specs {
		out[i] = sp.Name
	}
	return out, nil
}

// ResolveSelection resolves the independent module subset to operate on.
// Never pulls in unselected modules: if modulesFlag is provided it selects exactly those modules;
// otherwise it uses the node's declared modules, falling back to fallback (e.g. ["monitor"]).
func ResolveSelection(nodeModules []string, modulesFlag string, fallback []string) ([]string, error) {
	modulesFlag = strings.TrimSpace(modulesFlag)
	if modulesFlag != "" {
		parts := strings.Split(modulesFlag, ",")
		selected, err := SortAndValidate(parts)
		if err != nil {
			return nil, err
		}
		if len(selected) == 0 {
			return nil, fmt.Errorf("--modules must specify at least one module")
		}
		return selected, nil
	}

	pool := nodeModules
	if len(pool) == 0 {
		pool = fallback
	}
	if len(pool) == 0 {
		pool = []string{Monitor}
	}
	return SortAndValidate(pool)
}

// Contains reports whether a module name is present in list.
func Contains(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}
