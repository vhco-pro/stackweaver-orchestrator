// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package workspacediagram

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"
)

// field is one attribute the provider's rules know as a reference, with one identifier it holds.
type field struct {
	name  string
	types []string
	value string
	// places reports whether a network or subnet named here is where the resource runs.
	places bool
}

// reference is a field and the instance it names, or no instance when the state does not hold it.
type reference struct {
	field
	target string
}

// readable returns the attributes of an instance that the state does not mark as sensitive. An empty
// path marks all of them, and so does a mark this code cannot read.
func readable(attributes map[string]json.RawMessage, marks json.RawMessage) map[string]json.RawMessage {
	if len(marks) == 0 || string(marks) == "null" {
		return attributes
	}
	var paths [][]struct {
		Type  string `json:"type"`
		Value any    `json:"value"`
	}
	if json.Unmarshal(marks, &paths) != nil {
		return nil
	}
	for _, path := range paths {
		if len(path) == 0 {
			return nil
		}
		name, ok := path[0].Value.(string)
		if !ok || path[0].Type != "get_attr" {
			return nil
		}
		delete(attributes, name)
	}
	return attributes
}

// fieldReader reads the reference attributes of a state and the nested blocks that hold some, and
// nothing else. It reads token by token, so that a long list costs no more than its own bytes, and
// counts the different identifiers over the whole state.
type fieldReader struct {
	ctx    context.Context
	count  int
	tokens int
}

// tick reports whether the time of the request is over, asking for it only now and then.
func (f *fieldReader) tick() error {
	f.tokens++
	if f.tokens%1024 == 0 {
		return f.ctx.Err()
	}
	return nil
}

func (f *fieldReader) read(rules *providerRules, resourceType, id string, attributes map[string]json.RawMessage) ([]field, error) {
	into := &fieldSet{reader: f, rules: rules, nested: nestedAttributes()[rules.name][resourceType], seen: make(map[fieldKey]bool)}
	if parent, found := rules.parents[resourceType]; found {
		if at := strings.Index(id, parent.segment); at > 0 {
			if err := into.add(parent.field, []string{parent.parentType}, id[:at], true); err != nil {
				return nil, err
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(attributes)) {
		if rules.references[name] == nil && !into.nested[name] {
			continue
		}
		if err := into.value(json.NewDecoder(bytes.NewReader(attributes[name])), "", name, name); err != nil {
			return nil, err
		}
	}
	return into.fields, nil
}

type fieldKey struct {
	name, value string
	places      bool
}

type fieldSet struct {
	reader *fieldReader
	rules  *providerRules
	nested map[string]bool
	seen   map[fieldKey]bool
	fields []field
}

func (s *fieldSet) add(name string, types []string, value string, places bool) error {
	value = s.rules.normalized(value)
	if key := (fieldKey{name, value, places}); value != "" && !s.seen[key] {
		s.seen[key] = true
		s.reader.count++
		if s.reader.count > maxFields {
			return ErrLimit
		}
		s.fields = append(s.fields, field{name: name, types: types, value: value, places: places})
	}
	return nil
}

// value reads the next value of an attribute: an identifier, a list, or a block on the way to one.
func (s *fieldSet) value(from *json.Decoder, parent, name, path string) error {
	if err := s.reader.tick(); err != nil {
		return err
	}
	token, err := from.Token()
	if err != nil {
		return ErrFormat
	}
	if text, ok := token.(string); ok {
		places := parent == "" || s.rules.places[parent]
		full := parent + "." + name
		if types := s.rules.references[full]; types != nil {
			return s.add(full, types, text, places)
		}
		if types := s.rules.references[name]; types != nil {
			return s.add(name, types, text, places)
		}
		return nil
	}
	open, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	for from.More() {
		if open == '[' {
			if err := s.value(from, parent, name, path); err != nil {
				return err
			}
			continue
		}
		token, err := from.Token()
		if err != nil {
			return ErrFormat
		}
		key, _ := token.(string)
		if inner := path + "." + key; s.nested[inner] {
			err = s.value(from, name, key, inner)
		} else {
			err = s.skip(from)
		}
		if err != nil {
			return err
		}
	}
	if _, err := from.Token(); err != nil {
		return ErrFormat
	}
	return nil
}

func (s *fieldSet) skip(from *json.Decoder) error {
	for depth := 0; ; {
		if err := s.reader.tick(); err != nil {
			return err
		}
		token, err := from.Token()
		if err != nil {
			return ErrFormat
		}
		switch token {
		case json.Delim('['), json.Delim('{'):
			depth++
		case json.Delim(']'), json.Delim('}'):
			depth--
		}
		if depth == 0 {
			return nil
		}
	}
}

// index finds instances by the identifiers other resources use for them.
type index struct {
	instances    map[string]*resourceInstance
	byIdentifier map[string][]string
	compared     int
}

func identifierKey(rules *providerRules, resourceType, value string) string {
	return rules.name + "\x00" + resourceType + "\x00" + value
}

func (x *index) add(item *resourceInstance, attributes map[string]json.RawMessage) {
	values := map[string]bool{item.id: true}
	for _, name := range item.rules.identifiers {
		values[item.rules.normalized(attribute(attributes, name))] = true
	}
	for value := range values {
		if value != "" {
			key := identifierKey(item.rules, item.node.Type, value)
			x.byIdentifier[key] = append(x.byIdentifier[key], item.node.ID)
		}
	}
}

// find returns the one instance an identifier names. Two instances with the same identifier, or one
// of another provider configuration that the resource does not depend on, name nothing.
func (x *index) find(item *resourceInstance, types []string, value string) string {
	for _, mode := range []string{"managed", "data"} {
		var any, own string
		total, same := 0, 0
		for _, resourceType := range types {
			for _, address := range x.byIdentifier[identifierKey(item.rules, resourceType, value)] {
				x.compared++
				node := &x.instances[address].node
				if address == item.node.ID || node.Mode != mode {
					continue
				}
				total, any = total+1, address
				if node.Provider == item.node.Provider {
					same, own = same+1, address
				}
			}
		}
		switch {
		case same == 1:
			return own
		case total == 1 && item.dependsOn(any):
			return any
		case total > 0:
			return ""
		}
	}
	return ""
}

func (item *resourceInstance) dependsOn(address string) bool {
	if item.needs == nil {
		item.needs = make(map[string]bool)
		for _, targets := range item.recorded {
			for _, target := range targets {
				item.needs[target] = true
			}
		}
	}
	return item.needs[address]
}

func (x *index) resolve(ctx context.Context, item *resourceInstance) error {
	for i, field := range item.fields {
		if i%64 == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		target := x.find(item, field.types, field.value)
		if x.compared > maxComparisons {
			return ErrLimit
		}
		if target != "" && x.instances[target].dependsOn(item.node.ID) {
			// The provider wrote back who uses this resource, as Azure does with the machine of a
			// network interface.
			continue
		}
		item.references = append(item.references, reference{field: field, target: target})
	}
	item.fields = nil
	return nil
}

// owner returns the resource a part belongs to, through other parts: a listener rule belongs to the
// load balancer of its listener.
func (x *index) owner(item *resourceInstance) *resourceInstance {
	var found *resourceInstance
	for range 4 {
		if item.rules == nil || item.node.Mode != "managed" {
			break
		}
		name, target := item.rules.parts[item.node.Type], ""
		for _, reference := range item.references {
			if name != "" && reference.name == name {
				target = reference.target
				break
			}
		}
		if target == "" {
			break
		}
		item = x.instances[target]
		found = item
	}
	return found
}

// place finds the box a resource lies in. It leaves the resource outside when the state does not say.
func (x *index) place(item *resourceInstance) {
	if item.placed || item.placing || item.rules == nil {
		return
	}
	item.placing = true
	item.node.Parent = x.container(item)
	item.placing, item.placed = false, true
}

func (x *index) container(item *resourceInstance) string {
	rules, resourceType := item.rules, item.node.Type
	if rules.box(resourceType) {
		if rules.groups[resourceType] {
			return ""
		}
		if rules.subnets[resourceType] {
			if network := x.networkOf(item); network != "" {
				return network
			}
		}
		return x.groupOf(item)
	}
	if owner := x.owner(item); owner != nil {
		x.place(owner)
		if rules.box(owner.node.Type) {
			return owner.node.ID
		}
		return owner.node.Parent
	}
	if !outsideNetwork[resourceType] {
		if box := x.networkPlace(item); box != "" && rules.sameGroup(item.id, x.instances[box].id) {
			return box
		}
	}
	return x.groupOf(item)
}

// narrow drops the instances a resource does not use from its recorded dependencies. A dependency is
// recorded without its instance: a route through a NAT gateway names every public subnet, and the
// gateway lies in one of them. The instances that references and boxes lead to are the ones used.
// Without any, a dependency on a module used several times does not say which use it needs, and a
// line to each of them would be wrong for all but one.
func (x *index) narrow(item *resourceInstance) {
	several := func(targets []string) bool { return len(targets) > 1 }
	if !slices.ContainsFunc(item.recorded, several) {
		return
	}
	reached := map[string]bool{item.node.ID: true}
	pending := []string{item.node.ID}
	visit := func(address string) {
		if address != "" && !reached[address] {
			reached[address] = true
			pending = append(pending, address)
		}
	}
	for len(pending) > 0 {
		next := x.instances[pending[len(pending)-1]]
		pending = pending[:len(pending)-1]
		visit(next.node.Parent)
		for _, reference := range next.references {
			visit(reference.target)
		}
	}
	for i, targets := range item.recorded {
		if several(targets) {
			used := slices.DeleteFunc(slices.Clone(targets), func(target string) bool { return !reached[target] })
			other := func(target string) bool { return x.instances[target].base != x.instances[targets[0]].base }
			if len(used) > 0 || slices.ContainsFunc(targets, other) {
				item.recorded[i] = used
			}
		}
	}
}

// networkPlace returns the subnet a resource is in, or the network of its subnets when it spans several.
func (x *index) networkPlace(item *resourceInstance) string {
	subnets, unknown := x.subnetsOf(item, 0)
	switch {
	case len(subnets) == 1 && !unknown && !wholeNetwork[item.node.Type]:
		return subnets[0]
	case len(subnets) > 0:
		if network := x.sharedNetwork(subnets); network != "" {
			return network
		}
		return ""
	}
	if network := x.networkOf(item); network != "" {
		return network
	}
	var groups []string
	for _, reference := range item.references {
		if networkByMembership[reference.name] && reference.places && reference.target != "" {
			groups = append(groups, reference.target)
		}
	}
	return x.sharedNetwork(groups)
}

// subnetsOf returns the subnets of a resource, also through its subnet group or network interface.
// unknown reports a subnet the state does not hold.
func (x *index) subnetsOf(item *resourceInstance, depth int) (subnets []string, unknown bool) {
	for _, reference := range item.references {
		target := x.instances[reference.target]
		switch {
		case item.rules.subnets[reference.types[0]] && !reference.places:
		case item.rules.subnets[reference.types[0]]:
			if target == nil {
				unknown = true
			} else {
				subnets = append(subnets, reference.target)
			}
		case target != nil && depth == 0 && carriesSubnets(target.node.Type):
			more, missing := x.subnetsOf(target, depth+1)
			subnets, unknown = append(subnets, more...), unknown || missing
		}
	}
	slices.Sort(subnets)
	return slices.Compact(subnets), unknown
}

func carriesSubnets(resourceType string) bool {
	return strings.HasSuffix(resourceType, "_subnet_group") || resourceType == "aws_network_interface" ||
		resourceType == "azurerm_network_interface"
}

// networkOf returns the network an attribute of the resource names.
func (x *index) networkOf(item *resourceInstance) string {
	network := ""
	for _, reference := range item.references {
		if reference.target != "" && reference.places && item.rules.networks[reference.types[0]] {
			if network != "" && network != reference.target {
				return ""
			}
			network = reference.target
		}
	}
	return network
}

// sharedNetwork returns the network all the given resources lie in.
func (x *index) sharedNetwork(addresses []string) string {
	shared := ""
	for i, address := range addresses {
		item := x.instances[address]
		x.place(item)
		box := item.node.Parent
		if box == "" || !item.rules.networks[x.instances[box].node.Type] || (i > 0 && box != shared) {
			return ""
		}
		shared = box
	}
	return shared
}

// groupOf returns the resource group or namespace of a resource.
func (x *index) groupOf(item *resourceInstance) string {
	if item.rules == &azureRules {
		if group := azureGroup(item.id); group != "" && group != item.id {
			return x.find(item, []string{"azurerm_resource_group"}, group)
		}
		return ""
	}
	for _, reference := range item.references {
		if reference.target != "" && item.rules.groups[reference.types[0]] {
			return reference.target
		}
	}
	return ""
}

// sameGroup reports whether a box may hold a resource: an Azure network drawn in its resource group
// must not take in a machine of another one.
func (r *providerRules) sameGroup(id, box string) bool {
	return r != &azureRules || azureGroup(id) == azureGroup(box)
}

// azureGroup returns the resource group part of a normalized Azure resource id.
func azureGroup(id string) string {
	parts := strings.SplitN(id, "/", 6)
	if len(parts) < 5 || parts[1] != "subscriptions" || parts[3] != "resourcegroups" {
		return ""
	}
	return strings.Join(parts[:5], "/")
}
