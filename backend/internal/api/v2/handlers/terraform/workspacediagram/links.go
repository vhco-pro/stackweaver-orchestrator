// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package workspacediagram

import (
	"context"
	"slices"
)

// links returns the references of all instances and the recorded dependencies that say something of
// their own. A dependency that other links and boxes already lead to is left out.
func (x *index) links(ctx context.Context, ids []string) ([]Edge, error) {
	number := make(map[string]int, len(ids))
	for i, id := range ids {
		number[id] = i
	}
	steps := make([][]int, len(ids))
	var certain, recorded []Edge
	for i, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		item := x.instances[id]
		step := func(target string) { steps[i] = append(steps[i], number[target]) }
		// The boxes around a resource say where it is; a line to them would say it again.
		explained := map[string]bool{id: true}
		for parent := item.node.Parent; parent != ""; parent = x.instances[parent].node.Parent {
			explained[parent] = true
			step(parent)
		}
		for _, reference := range item.references {
			if target := reference.target; target != "" && !explained[target] {
				explained[target] = true
				step(target)
				if len(certain) == maxLinks {
					return nil, ErrLimit
				}
				certain = append(certain, Edge{Source: id, Target: target, Kind: "reference"})
			}
		}
		for at, targets := range item.recorded {
			if slices.ContainsFunc(targets, func(target string) bool { return explained[target] }) {
				continue
			}
			scope := "configuration"
			if len(targets) == 1 && targets[0] == item.dependencies[at] {
				scope = ""
			}
			for _, target := range targets {
				step(target)
				recorded = append(recorded, Edge{Source: id, Target: target, Kind: "ordering", Scope: scope})
			}
		}
		// A lookup is not drawn by default, so what it leads to is not shown by it.
		if item.node.Mode == "data" && !item.node.Group {
			steps[i] = nil
		}
	}
	further := indirect(steps)
	recorded = slices.DeleteFunc(recorded, func(link Edge) bool {
		return further[number[link.Source]].has(number[link.Target])
	})
	if len(certain)+len(recorded) > maxLinks {
		return nil, ErrLimit
	}
	return append(certain, recorded...), nil
}

// markImplied folds the parts of a graph as the default view does, and marks the ordering links that
// the drawn links and boxes then already lead to.
func markImplied(diagram *Graph) {
	number := make(map[string]int, len(diagram.Nodes))
	drawn := make([]int, len(diagram.Nodes))
	lookups := 0
	for i, node := range diagram.Nodes {
		number[node.ID] = i
		if node.Lookup {
			lookups++
		}
	}
	for i, node := range diagram.Nodes {
		drawn[i] = i
		if node.PartOf != "" {
			drawn[i] = number[node.PartOf]
		}
		if node.Lookup && lookups < len(diagram.Nodes) {
			drawn[i] = -1
		}
	}
	steps := make([][]int, len(diagram.Nodes))
	around := make([]map[int]bool, len(diagram.Nodes))
	for i := range diagram.Nodes {
		around[i] = map[int]bool{}
		for parent := diagram.Nodes[i].Parent; parent != ""; parent = diagram.Nodes[number[parent]].Parent {
			around[i][number[parent]] = true
			steps[i] = append(steps[i], number[parent])
		}
	}
	for _, link := range diagram.Edges {
		source, target := drawn[number[link.Source]], drawn[number[link.Target]]
		if source >= 0 && target >= 0 && source != target && !around[source][target] && !around[target][source] {
			steps[source] = append(steps[source], target)
		}
	}
	further := indirect(steps)
	for i, link := range diagram.Edges {
		source, target := drawn[number[link.Source]], drawn[number[link.Target]]
		diagram.Edges[i].Implied = link.Kind == "ordering" && source >= 0 && target >= 0 && source != target && further[source].has(target)
	}
}

type bitset []uint64

func (b bitset) has(i int) bool { return b[i/64]&(1<<(i%64)) != 0 }
func (b bitset) set(i int)      { b[i/64] |= 1 << (i % 64) }

func (b bitset) add(other bitset) {
	for i, word := range other {
		b[i] |= word
	}
}

// indirect returns, for each node, the nodes it leads to in two steps or more. Nodes on a loop count
// as one, so that a step into a loop is never explained by the loop itself.
func indirect(steps [][]int) []bitset {
	loop, order := loops(steps)
	words := (len(steps) + 63) / 64
	reached := make([]bitset, len(order)) // by loop, the loop itself not included
	members := make([]bitset, len(order))
	for i := range order {
		reached[i], members[i] = make(bitset, words), make(bitset, words)
	}
	for node := range steps {
		members[loop[node]].set(node)
	}
	// Loops are numbered in the order they were completed: each one after all it leads to.
	for at, nodes := range order {
		for _, node := range nodes {
			for _, next := range steps[node] {
				if to := loop[next]; to != at {
					reached[at].add(reached[to])
					reached[at].add(members[to])
				}
			}
		}
	}
	out := make([]bitset, len(steps))
	for node := range steps {
		out[node] = make(bitset, words)
		for _, next := range steps[node] {
			if loop[next] != loop[node] {
				out[node].add(reached[loop[next]])
			}
		}
	}
	return out
}

// loops groups the nodes that lead to each other (Tarjan's algorithm, without recursion).
func loops(steps [][]int) (loop []int, order [][]int) {
	loop = make([]int, len(steps))
	index, low := make([]int, len(steps)), make([]int, len(steps))
	at := make([]int, len(steps))
	open := make([]bool, len(steps))
	var stack, path []int
	count := 0
	for start := range steps {
		if index[start] != 0 {
			continue
		}
		path = append(path, start)
		for len(path) > 0 {
			node := path[len(path)-1]
			if index[node] == 0 {
				count++
				index[node], low[node], open[node] = count, count, true
				stack = append(stack, node)
			}
			if at[node] < len(steps[node]) {
				next := steps[node][at[node]]
				at[node]++
				switch {
				case index[next] == 0:
					path = append(path, next)
				case open[next]:
					low[node] = min(low[node], index[next])
				}
				continue
			}
			path = path[:len(path)-1]
			if len(path) > 0 {
				low[path[len(path)-1]] = min(low[path[len(path)-1]], low[node])
			}
			if low[node] != index[node] {
				continue
			}
			var nodes []int
			for {
				last := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				open[last], loop[last] = false, len(order)
				nodes = append(nodes, last)
				if last == node {
					break
				}
			}
			order = append(order, nodes)
		}
	}
	return loop, order
}
