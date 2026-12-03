package legacy

import (
	"fmt"
	"slices"

	"github.com/bifrost0x/webssh/internal/store"
)

// Group places a step in the dependency order of the migration.
// Steps run group by group, and in registration order within a group.
type Group int

// Groups in dependency order.
const (
	GroupAccounts Group = iota
	GroupFactors
	GroupSettings
	GroupKeys
	GroupHosts
	GroupHostTrust
	GroupCommands
	GroupHostContext
	GroupAutomation
	GroupTerminal
	// GroupInventory holds steps that only account for legacy paths left
	// in place.
	GroupInventory
)

// Entities are the entity IDs of the migration:
// E01 to E41 and A01 to A13.
var Entities = func() []string {
	ids := make([]string, 0, 54)
	for i := 1; i <= 41; i++ {
		ids = append(ids, fmt.Sprintf("E%02d", i))
	}
	for i := 1; i <= 13; i++ {
		ids = append(ids, fmt.Sprintf("A%02d", i))
	}
	return ids
}()

// Registry holds the migration steps. A run creates fresh steps from the
// factories, so a registry can serve a dry run and a migration one after
// the other.
type Registry struct {
	steps   []registered
	schemas []store.Schema
}

type registered struct {
	group   Group
	entity  string
	version int
	newStep func() Step
	// perAccount: the run handles the step one account at a time (see
	// accountStep).
	perAccount bool
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{} }

// Add registers a step. newStep is called once per run. An entity can be
// registered only once; the area that migrates an entity registers its
// step after the core steps (RegisterSteps).
func (r *Registry) Add(g Group, newStep func() Step) error {
	return r.add(g, newStep, nil)
}

// add registers a step; wrap, if set, decorates every instance (test
// fault injection) without hiding what the step itself is.
func (r *Registry) add(g Group, newStep func() Step, wrap func(Step) Step) error {
	s := newStep()
	if err := r.claim(s.Entity()); err != nil {
		return err
	}
	reg := registered{group: g, entity: s.Entity(), version: s.Version(), newStep: newStep, perAccount: isAccountStep(s)}
	if wrap != nil {
		reg.newStep = func() Step { return wrap(newStep()) }
	}
	r.steps = append(r.steps, reg)
	return nil
}

func (r *Registry) claim(entity string) error {
	if !slices.Contains(Entities, entity) {
		return fmt.Errorf("legacy: %q is not an entity of the migration", entity)
	}
	if slices.Contains(r.Covered(), entity) {
		return fmt.Errorf("legacy: entity %s is registered twice", entity)
	}
	return nil
}

// Schemas registers capability schemas that the staging database needs
// before the steps write. A schema registered twice is applied once.
func (r *Registry) Schemas(schemas ...store.Schema) {
	for _, s := range schemas {
		if !slices.ContainsFunc(r.schemas, func(o store.Schema) bool { return o.Owner == s.Owner }) {
			r.schemas = append(r.schemas, s)
		}
	}
}

// Covered lists the entities registered as a step.
func (r *Registry) Covered() []string {
	var out []string
	for _, s := range r.steps {
		out = append(out, s.entity)
	}
	return out
}

// StepEntities lists the entities registered as a step, in the order a
// run executes them.
func (r *Registry) StepEntities() []string {
	var out []string
	for _, s := range r.ordered() {
		out = append(out, s.entity)
	}
	return out
}

// WrapSteps replaces every step of later runs with wrap(step). The
// wrapper must keep the step's entity and version. It serves fault
// injection over a build's complete registry (crash tests).
func (r *Registry) WrapSteps(wrap func(Step) Step) {
	for i := range r.steps {
		next := r.steps[i].newStep
		r.steps[i].newStep = func() Step { return wrap(next()) }
	}
}

// Uncovered lists the entities of the migration without a step. A build
// whose registry leaves any refuses to migrate (Options.RequireCoverage)
// and to restore a Python backup.
func (r *Registry) Uncovered() []string {
	covered := r.Covered()
	var out []string
	for _, e := range Entities {
		if !slices.Contains(covered, e) {
			out = append(out, e)
		}
	}
	return out
}

// coverage is the coverage list of the migration record.
func (r *Registry) coverage() []Coverage {
	out := []Coverage{}
	for _, s := range r.ordered() {
		out = append(out, Coverage{Entity: s.entity, Version: s.version, Kind: CoverStep})
	}
	return out
}

// ordered returns the steps in dependency order.
func (r *Registry) ordered() []registered {
	out := slices.Clone(r.steps)
	slices.SortStableFunc(out, func(a, b registered) int { return int(a.group) - int(b.group) })
	return out
}

// instance creates a step and checks that the factory returns the entity
// and version it was registered with.
func (reg registered) instance() (Step, error) {
	s := reg.newStep()
	if s.Entity() != reg.entity || s.Version() != reg.version {
		return nil, fmt.Errorf("legacy: step factory for %s returned %s version %d", reg.entity, s.Entity(), s.Version())
	}
	return s, nil
}

// segments creates the steps of one run in dependency order. A step over
// the whole source gets its instance now; consecutive account steps form
// one segment whose instances the run creates per account, unless
// wholeSource treats them as steps over the whole source.
func (r *Registry) segments(wholeSource bool) ([]segment, error) {
	var out []segment
	for _, reg := range r.ordered() {
		if reg.perAccount && !wholeSource {
			if n := len(out); n > 0 && out[n-1].step == nil {
				out[n-1].accounts = append(out[n-1].accounts, reg)
			} else {
				out = append(out, segment{accounts: []registered{reg}})
			}
			continue
		}
		s, err := reg.instance()
		if err != nil {
			return nil, err
		}
		out = append(out, segment{step: s})
	}
	return out, nil
}
