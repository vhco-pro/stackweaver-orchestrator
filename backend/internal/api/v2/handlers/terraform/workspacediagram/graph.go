// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package workspacediagram

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/vhco-pro/stackgraph/pkg/graph"
	"github.com/vhco-pro/stackgraph/pkg/mapping"
	"github.com/zclconf/go-cty/cty"
)

const MaxBytes = 32 << 20

const (
	maxInstances = 2000
	// maxRecorded bounds the dependencies read. OpenTofu records every indirect one, so a state of a
	// few hundred resources holds thousands, and only a small part of them says something of its own.
	maxRecorded = 100_000
	// maxFields bounds the different identifiers read from the reference attributes.
	maxFields = 100_000
	// maxAddress bounds a resource address, which is parsed.
	maxAddress = 8192
	// maxLinks bounds what is drawn.
	maxLinks = 10_000
)

// maxComparisons bounds the work of matching dependencies written without instance keys. It is
// far above the graph limits: a module used many times compares each such dependency with every
// instance of the module.
const maxComparisons = 5_000_000

var (
	ErrLimit     = errors.New("state exceeds the graph limit")
	ErrFormat    = errors.New("unsupported Terraform state format")
	ErrEncrypted = errors.New("state is encrypted by OpenTofu")
)

type Graph struct {
	Nodes         []Node `json:"nodes"`
	Edges         []Edge `json:"edges"`
	InstanceEdges []Edge `json:"instanceEdges"`
}

type Node struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
	// Label is the type in words, and Icon the path of its icon in the mappings.
	Label    string `json:"label"`
	Icon     string `json:"icon,omitempty"`
	Mode     string `json:"mode"`
	Module   string `json:"module,omitempty"`
	Provider string `json:"provider"`
	Service  string `json:"service,omitempty"`
	Category string `json:"category,omitempty"`
	Parent   string `json:"parent,omitempty"`
	Group    bool   `json:"group,omitempty"`
	// Lookup is a data source with nothing managed in it or on it. The default view leaves it out.
	Lookup bool `json:"lookup,omitempty"`
	// PartOf is the card of the resource this one only adds to or connects: a route of its route
	// table, a rule of its security group.
	PartOf    string   `json:"partOf,omitempty"`
	Instances []string `json:"instances"`
}

// Edge points from a resource to what it uses. A reference is an identifier found in the state; an
// ordering link is a dependency OpenTofu recorded and no reference explains.
//
// Implied is an ordering link that the default view leaves out: once each part is folded into the
// resource it belongs to, the other links and boxes already lead there.
type Edge struct {
	Source  string `json:"source"`
	Target  string `json:"target"`
	Kind    string `json:"kind"`
	Scope   string `json:"scope,omitempty"`
	Implied bool   `json:"implied,omitempty"`
}

type stateFile struct {
	Version    int             `json:"version"`
	Encryption json.RawMessage `json:"encryption_version"`
	Resources  []resource      `json:"resources"`
}

type resource struct {
	Module    string     `json:"module"`
	Mode      string     `json:"mode"`
	Type      string     `json:"type"`
	Name      string     `json:"name"`
	Provider  string     `json:"provider"`
	Instances []instance `json:"instances"`
}

type instance struct {
	Key          json.RawMessage            `json:"index_key"`
	Deposed      string                     `json:"deposed"`
	Attributes   map[string]json.RawMessage `json:"attributes"`
	Sensitive    json.RawMessage            `json:"sensitive_attributes"`
	Dependencies []string                   `json:"dependencies"`
}

type resourceInstance struct {
	node         Node
	base         string
	rules        *providerRules
	id           string
	dependencies []string
	address      []addressPart
	fields       []field
	references   []reference
	recorded     [][]string      // the instances each dependency names
	needs        map[string]bool // the same instances, once asked for
	placing      bool
	placed       bool
}

var providerTypes = map[string][]string{
	"hashicorp/aws": {"aws_"}, "hashicorp/azurerm": {"azurerm_"},
	"hashicorp/google": {"google_"}, "hashicorp/google-beta": {"google_"},
	"oracle/oci": {"oci_"}, "hashicorp/kubernetes": {"kubernetes_"},
}

func providerSource(address string) string {
	_, rest, found := strings.Cut(address, `provider["`)
	if !found {
		return ""
	}
	source, _, _ := strings.Cut(rest, `"]`)
	parts := strings.Split(source, "/")
	if len(parts) == 3 && (parts[0] == "registry.terraform.io" || parts[0] == "registry.opentofu.org") {
		return strings.Join(parts[1:], "/")
	}
	return ""
}

func mappedResource(registry *mapping.Registry, source, resourceType string) *graph.MappingResult {
	for _, prefix := range providerTypes[source] {
		if strings.HasPrefix(resourceType, prefix) {
			return registry.Lookup(resourceType)
		}
	}
	return nil
}

func instanceAddress(base string, key json.RawMessage) (string, error) {
	if len(key) == 0 || string(key) == "null" {
		return base, nil
	}
	if key[0] != '"' {
		number, err := strconv.ParseInt(string(key), 10, 64)
		if err != nil {
			return "", ErrFormat
		}
		return base + "[" + strconv.FormatInt(number, 10) + "]", nil
	}
	var name string
	if err := json.Unmarshal(key, &name); err != nil {
		return "", ErrFormat
	}
	return base + "[" + string(hclwrite.TokensForValue(cty.StringVal(name)).Bytes()) + "]", nil
}

// Project renders only graph metadata. State values are used to resolve typed
// containment references and never leave this function.
func Project(ctx context.Context, raw []byte, registry *mapping.Registry) (Graph, error) {
	if len(raw) > MaxBytes {
		return Graph{}, ErrLimit
	}
	var saved stateFile
	if err := json.Unmarshal(raw, &saved); err != nil {
		return Graph{}, ErrFormat
	}
	if len(saved.Encryption) > 0 {
		return Graph{}, ErrEncrypted
	}
	if saved.Version != 4 {
		return Graph{}, ErrFormat
	}

	instances := make(map[string]*resourceInstance)
	byBase := make(map[string][]string)
	byConfiguration := make(map[string][]string)
	known := &index{instances: instances, byIdentifier: make(map[string][]string)}
	reader := &fieldReader{ctx: ctx}
	declared := 0
	for _, resource := range saved.Resources {
		if resource.Name == "" || resource.Type == "" || (resource.Mode != "managed" && resource.Mode != "data") {
			continue
		}
		base := resource.Type + "." + resource.Name
		if resource.Mode == "data" {
			base = "data." + base
		}
		if resource.Module != "" {
			base = resource.Module + "." + base
		}
		source := providerSource(resource.Provider)
		match := mappedResource(registry, source, resource.Type)
		for _, rawInstance := range resource.Instances {
			if err := ctx.Err(); err != nil {
				return Graph{}, err
			}
			if rawInstance.Deposed != "" {
				continue
			}
			address, err := instanceAddress(base, rawInstance.Key)
			if err != nil {
				return Graph{}, err
			}
			slices.Sort(rawInstance.Dependencies)
			dependencies := slices.Compact(rawInstance.Dependencies)
			declared += len(dependencies)
			if len(instances) >= maxInstances || len(address) > maxAddress || len(resource.Provider) > maxAddress || declared > maxRecorded {
				return Graph{}, ErrLimit
			}
			if _, duplicate := instances[address]; duplicate {
				return Graph{}, ErrFormat
			}
			node := Node{
				ID: address, Name: resource.Name, Type: resource.Type, Mode: resource.Mode, Label: typeLabel(resource.Type),
				Module: resource.Module, Provider: resource.Provider, Instances: []string{address},
			}
			if match != nil {
				node.Service, node.Category, node.Icon = match.Service, match.Category, typeIcon(match.Icon)
			}
			rules := rulesByProvider[source]
			node.Group = rules.box(resource.Type) && resource.Mode == "managed"
			item := &resourceInstance{node: node, base: base, rules: rules, dependencies: dependencies, address: addressParts(address)}
			if rules != nil {
				attributes := readable(rawInstance.Attributes, rawInstance.Sensitive)
				item.id = rules.normalized(attribute(attributes, "id"))
				if item.fields, err = reader.read(rules, resource.Type, item.id, attributes); err != nil {
					return Graph{}, err
				}
				known.add(item, attributes)
			}
			instances[address] = item
			byBase[base] = append(byBase[base], address)
			if key := configurationKey(item.address); key != "" {
				byConfiguration[key] = append(byConfiguration[key], address)
			}
		}
	}

	ids := make([]string, 0, len(instances))
	for id := range instances {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	comparisons, recorded := 0, 0
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return Graph{}, err
		}
		item := instances[id]
		for _, dependency := range item.dependencies {
			if len(dependency) > maxAddress {
				return Graph{}, ErrLimit
			}
			if err := ctx.Err(); err != nil {
				return Graph{}, err
			}
			targets := byBase[dependency]
			if _, exists := instances[dependency]; exists {
				targets = []string{dependency}
			}
			if len(targets) == 0 {
				reference := addressParts(dependency)
				for _, candidate := range byConfiguration[configurationKey(reference)] {
					comparisons++
					if comparisons > maxComparisons {
						return Graph{}, ErrLimit
					}
					if comparisons%1024 == 0 && ctx.Err() != nil {
						return Graph{}, ctx.Err()
					}
					if compatibleAddress(reference, item.address, instances[candidate].address) {
						targets = append(targets, candidate)
					}
				}
			}
			item.recorded = append(item.recorded, targets)
			if recorded += len(targets); recorded > maxRecorded {
				return Graph{}, ErrLimit
			}
		}
	}

	for _, id := range ids {
		if err := known.resolve(ctx, instances[id]); err != nil {
			return Graph{}, err
		}
	}
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return Graph{}, err
		}
		known.place(instances[id])
	}
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return Graph{}, err
		}
		known.narrow(instances[id])
	}
	// A looked-up network is a box once a managed resource lies in it.
	for _, id := range ids {
		if instances[id].node.Mode != "managed" {
			continue
		}
		for parent := instances[id].node.Parent; parent != "" && !instances[parent].node.Group; parent = instances[parent].node.Parent {
			instances[parent].node.Group = true
		}
	}
	for _, id := range ids {
		if parent := instances[id].node.Parent; parent != "" && !instances[parent].node.Group {
			instances[id].node.Parent = ""
		}
	}

	attached := make(map[string]bool)
	for _, id := range ids {
		if owner := known.owner(instances[id]); owner != nil {
			attached[owner.node.Instances[0]] = true
		}
	}

	diagram := Graph{Nodes: []Node{}, Edges: []Edge{}, InstanceEdges: []Edge{}}
	cards := make(map[string]int)
	cardByInstance := make(map[string]string)
	for _, id := range ids {
		item := instances[id]
		// What this state adds to a looked-up resource is a card of its own.
		if owner := known.owner(item); owner != nil && owner.node.Mode == "managed" {
			item.node.PartOf = cardID(owner)
		}
		item.node.Lookup = item.node.Mode == "data" && !item.node.Group && !attached[id]
		card := cardID(item)
		if item.node.PartOf != "" {
			card += " + " + item.node.PartOf
		}
		cardByInstance[id] = card
		if index, exists := cards[card]; exists {
			diagram.Nodes[index].Lookup = diagram.Nodes[index].Lookup && item.node.Lookup
			diagram.Nodes[index].Instances = append(diagram.Nodes[index].Instances, id)
			continue
		}
		node := item.node
		node.ID = card
		cards[card] = len(diagram.Nodes)
		diagram.Nodes = append(diagram.Nodes, node)
	}

	seen := make(map[Edge]bool)
	seenInstances := make(map[Edge]bool)
	addLink := func(source, target, kind, scope string) {
		link := Edge{Source: source, Target: target, Kind: kind, Scope: scope}
		if source == target || seenInstances[link] {
			return
		}
		seenInstances[link] = true
		diagram.InstanceEdges = append(diagram.InstanceEdges, link)
		addEdge(&diagram, seen, Edge{Source: cardByInstance[source], Target: cardByInstance[target], Kind: kind})
	}
	links, err := known.links(ctx, ids)
	if err != nil {
		return Graph{}, err
	}
	for _, link := range links {
		addLink(link.Source, link.Target, link.Kind, link.Scope)
	}
	markImplied(&diagram)
	return diagram, nil
}

// cardID groups the instances of one resource that lie in the same place. A box is one instance.
func cardID(item *resourceInstance) string {
	if item.node.Group {
		return item.node.Instances[0]
	}
	if item.node.Parent != "" {
		return item.base + " → " + item.node.Parent
	}
	return item.base
}

func attribute(attributes map[string]json.RawMessage, field string) string {
	var value string
	if err := json.Unmarshal(attributes[field], &value); err != nil {
		return ""
	}
	return value
}

func addEdge(diagram *Graph, seen map[Edge]bool, edge Edge) {
	if edge.Source != edge.Target && !seen[edge] {
		seen[edge] = true
		diagram.Edges = append(diagram.Edges, edge)
	}
}

type addressPart struct {
	name string
	key  cty.Value
}

func addressParts(address string) []addressPart {
	traversal, diagnostics := hclsyntax.ParseTraversalAbs([]byte(address), "address", hcl.InitialPos)
	if diagnostics.HasErrors() {
		return nil
	}
	var parts []addressPart
	for _, step := range traversal {
		switch step := step.(type) {
		case hcl.TraverseRoot:
			parts = append(parts, addressPart{name: step.Name})
		case hcl.TraverseAttr:
			parts = append(parts, addressPart{name: step.Name})
		case hcl.TraverseIndex:
			parts[len(parts)-1].key = step.Key
		}
	}
	return parts
}

func configurationKey(parts []addressPart) string {
	names := make([]string, len(parts))
	for i, part := range parts {
		names[i] = part.name
	}
	return strings.Join(names, ".")
}

// An omitted key applies within matching enclosing modules. It does not pair
// unrelated module or resource instance indexes.
func compatibleAddress(reference, consumer, candidate []addressPart) bool {
	if len(reference) != len(candidate) || len(reference) == 0 {
		return false
	}
	for i, part := range reference {
		if part.key != cty.NilVal && !part.key.RawEquals(candidate[i].key) {
			return false
		}
	}
	for i := 0; i+1 < len(reference) && i+1 < len(consumer) &&
		reference[i].name == "module" && consumer[i].name == "module" &&
		reference[i+1].name == consumer[i+1].name; i += 2 {
		if reference[i+1].key != cty.NilVal && !reference[i+1].key.RawEquals(consumer[i+1].key) {
			break
		}
		if reference[i+1].key == cty.NilVal && consumer[i+1].key != cty.NilVal &&
			!consumer[i+1].key.RawEquals(candidate[i+1].key) {
			return false
		}
	}
	return true
}
