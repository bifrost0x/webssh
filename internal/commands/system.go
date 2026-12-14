package commands

import (
	_ "embed"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"sync"

	"github.com/bifrost0x/webssh/internal/pyjson"
)

// systemCommandsJSON is app/resources/commands/system_commands.json, the
// built-in templates (ids sys-NNN). Their names and descriptions are
// translated by the page (static/i18n/commands). A test keeps the copy
// equal to the Python resource while both exist.
//
//go:embed system_commands.json
var systemCommandsJSON []byte

// moreCommandsJSON holds the built-in templates added after the Python
// release, in the same shape. They live in a file of their own so that
// system_commands.json stays the Python resource byte for byte.
//
//go:embed system_commands_more.json
var moreCommandsJSON []byte

// guideJSON maps every built-in template to what the session panel sorts
// and filters by: "topic", the tool the host must have ("needs"), whether
// the command needs root ("sudo"), "featured" and, for a combination, the
// ids of its "steps".
//
//go:embed system_guide.json
var guideJSON []byte

func loadTemplates(raw []byte) ([]jsontext.Value, error) {
	doc, _, err := pyjson.Load(raw)
	if err != nil {
		return nil, fmt.Errorf("commands: built-in templates: %w", err)
	}
	items, ok := pyjson.Items(doc)
	if !ok {
		return nil, fmt.Errorf("commands: built-in templates are not a list")
	}
	return items, nil
}

var systemCommands = sync.OnceValues(func() ([]jsontext.Value, error) {
	return loadTemplates(systemCommandsJSON)
})

// guidedCommands are all built-in templates, each with the members of its
// guide entry.
var guidedCommands = sync.OnceValues(func() ([]jsontext.Value, error) {
	items, err := systemCommands()
	if err != nil {
		return nil, err
	}
	more, err := loadTemplates(moreCommandsJSON)
	if err != nil {
		return nil, err
	}
	doc, _, err := pyjson.Load(guideJSON)
	if err != nil {
		return nil, fmt.Errorf("commands: template guide: %w", err)
	}
	out := make([]jsontext.Value, 0, len(items)+len(more))
	for _, it := range append(items[:len(items):len(items)], more...) {
		members, ok := pyjson.Members(it)
		if !ok {
			return nil, fmt.Errorf("commands: built-in template %s is not an object", it)
		}
		id, _ := pyjson.Get(it, "id")
		var name string
		if err := json.Unmarshal(id, &name); err != nil {
			return nil, fmt.Errorf("commands: built-in template without id: %s", it)
		}
		entry, ok := pyjson.Get(doc, name)
		extra, isObject := pyjson.Members(entry)
		if !ok || !isObject {
			return nil, fmt.Errorf("commands: built-in template %s has no guide entry", name)
		}
		for _, m := range extra {
			members = pyjson.Set(members, m.Name, m.Value)
		}
		out = append(out, pyjson.Object(members))
	}
	return out, nil
})

// SystemCommands returns the built-in templates as the library lists
// them: each with its guide members, isSystem true and userId null.
func SystemCommands() ([]jsontext.Value, error) {
	items, err := guidedCommands()
	if err != nil {
		return nil, err
	}
	out := make([]jsontext.Value, len(items))
	for i, it := range items {
		members, ok := pyjson.Members(it)
		if !ok {
			return nil, fmt.Errorf("commands: built-in template %d is not an object", i)
		}
		members = pyjson.Set(members, "isSystem", jsontext.Value("true"))
		members = pyjson.Set(members, "userId", jsontext.Value("null"))
		out[i] = pyjson.Object(members)
	}
	return out, nil
}
