// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package workspacediagram

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/vhco-pro/stackgraph/pkg/graph"
	"github.com/vhco-pro/stackgraph/pkg/mapping"
	"github.com/zclconf/go-cty/cty"
)

const MaxBytes = 32 << 20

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
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Mode      string   `json:"mode"`
	Module    string   `json:"module,omitempty"`
	Provider  string   `json:"provider"`
	Service   string   `json:"service,omitempty"`
	Category  string   `json:"category,omitempty"`
	Parent    string   `json:"parent,omitempty"`
	Group     bool     `json:"group,omitempty"`
	Instances []string `json:"instances"`
}

type Edge struct {
	Source string `json:"source"`
	Target string `json:"target"`
	Kind   string `json:"kind"`
	Scope  string `json:"scope,omitempty"`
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
	Key          any                        `json:"index_key"`
	Deposed      string                     `json:"deposed"`
	Attributes   map[string]json.RawMessage `json:"attributes"`
	Dependencies []string                   `json:"dependencies"`
}

type resourceInstance struct {
	node         Node
	base         string
	source       string
	attributes   map[string]json.RawMessage
	dependencies []string
	address      []addressPart
	mapping      *graph.MappingResult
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

func instanceAddress(base string, key any) (string, error) {
	switch value := key.(type) {
	case nil:
		return base, nil
	case string:
		tokens := hclwrite.TokensForValue(cty.StringVal(value))
		return base + "[" + string(tokens.Bytes()) + "]", nil
	case json.Number:
		if _, err := value.Int64(); err == nil {
			return base + "[" + value.String() + "]", nil
		}
	}
	return "", ErrFormat
}

// Project renders only graph metadata. State values are used to resolve typed
// containment references and never leave this function.
func Project(ctx context.Context, raw []byte, registry *mapping.Registry) (Graph, error) {
	if len(raw) > MaxBytes {
		return Graph{}, ErrLimit
	}
	var saved stateFile
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&saved); err != nil {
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
	byReference := make(map[string][]string)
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
			if len(instances) >= 2000 || len(address) > 8192 || len(resource.Provider) > 8192 || declared > 10000 {
				return Graph{}, ErrLimit
			}
			if _, duplicate := instances[address]; duplicate {
				return Graph{}, ErrFormat
			}
			node := Node{
				ID: address, Name: resource.Name, Type: resource.Type, Mode: resource.Mode,
				Module: resource.Module, Provider: resource.Provider, Instances: []string{address},
			}
			if match != nil {
				node.Service, node.Category = match.Service, match.Category
				node.Group = match.IsGroup && resource.Mode == "managed"
			}
			instances[address] = &resourceInstance{
				node: node, base: base, source: source,
				attributes: rawInstance.Attributes, dependencies: dependencies, address: addressParts(address), mapping: match,
			}
			byBase[base] = append(byBase[base], address)
			if key := configurationKey(instances[address].address); key != "" {
				byConfiguration[key] = append(byConfiguration[key], address)
			}
			if node.Group {
				identifiers := make(map[string]bool)
				for _, field := range []string{"id", "self_link"} {
					if value := attribute(rawInstance.Attributes, field); value != "" && !identifiers[value] {
						identifiers[value] = true
						key := referenceKey(source, resource.Type, value)
						byReference[key] = append(byReference[key], address)
					}
				}
			}
		}
	}

	ids := make([]string, 0, len(instances))
	for id := range instances {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	for _, id := range ids {
		item := instances[id]
		match := item.mapping
		if match == nil || match.GroupParent == "" || match.ParentRef == "" {
			continue
		}
		ref := attribute(item.attributes, match.ParentRef)
		if ref == "" {
			continue
		}
		options := byReference[referenceKey(item.source, match.GroupParent, ref)]
		if len(options) == 1 && options[0] != id && !ancestorOf(instances, id, options[0]) {
			item.node.Parent = options[0]
		}
	}

	diagram := Graph{Nodes: []Node{}, Edges: []Edge{}, InstanceEdges: []Edge{}}
	cards := make(map[string]int)
	cardByInstance := make(map[string]string)
	for _, id := range ids {
		item := instances[id]
		cardID := item.base
		if item.node.Group {
			cardID = id
		} else if item.node.Parent != "" {
			cardID += " → " + item.node.Parent
		}
		cardByInstance[id] = cardID
		if index, exists := cards[cardID]; exists {
			diagram.Nodes[index].Instances = append(diagram.Nodes[index].Instances, id)
			continue
		}
		item.node.ID = cardID
		cards[cardID] = len(diagram.Nodes)
		diagram.Nodes = append(diagram.Nodes, item.node)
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
	comparisons := 0
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return Graph{}, err
		}
		item := instances[id]
		if item.node.Parent != "" {
			addLink(item.node.Parent, id, "reference", "")
		}
		for _, dependency := range item.dependencies {
			if _, exists := instances[dependency]; exists {
				addLink(dependency, id, "ordering", "")
				continue
			}
			targets := byBase[dependency]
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
			for _, source := range targets {
				addLink(source, id, "ordering", "configuration")
				if len(diagram.InstanceEdges) > 10000 {
					return Graph{}, ErrLimit
				}
			}
		}
	}
	return diagram, nil
}

func attribute(attributes map[string]json.RawMessage, field string) string {
	var value string
	if err := json.Unmarshal(attributes[field], &value); err != nil {
		return ""
	}
	return value
}

func referenceKey(provider, resourceType, value string) string {
	return provider + "\x00" + resourceType + "\x00" + value
}

func ancestorOf(instances map[string]*resourceInstance, id, target string) bool {
	for target != "" {
		if target == id {
			return true
		}
		target = instances[target].node.Parent
	}
	return false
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
