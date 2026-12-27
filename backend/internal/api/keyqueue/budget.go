// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package keyqueue

import "sync"

// Budget limits how much the requests that wait in memory hold together, for each owner and in total. A nil
// Budget has no limit.
type Budget struct {
	perOwner, total int64

	mu   sync.Mutex
	used int64
	by   map[string]int64 // what each owner holds; an owner with nothing has no entry
}

// NewBudget returns a budget of perOwner for each owner and total for all.
func NewBudget(perOwner, total int64) *Budget {
	return &Budget{perOwner: perOwner, total: total, by: map[string]int64{}}
}

// Take takes size once from the total and from each of the owners, which are distinct. It takes nothing and
// returns ok false when any of them has too little left. The caller calls release, once, when it no longer
// holds what it took size for.
func (b *Budget) Take(size int64, owners ...string) (release func(), ok bool) {
	if b == nil {
		return func() {}, true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used+size > b.total {
		return nil, false
	}
	for _, owner := range owners {
		if b.by[owner]+size > b.perOwner {
			return nil, false
		}
	}
	b.used += size
	for _, owner := range owners {
		b.by[owner] += size
	}
	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.used -= size
		for _, owner := range owners {
			if b.by[owner] -= size; b.by[owner] == 0 {
				delete(b.by, owner)
			}
		}
	}, true
}

// Used is how much is taken now.
func (b *Budget) Used() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}
