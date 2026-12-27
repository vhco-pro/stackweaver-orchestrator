// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package keyqueue

import "testing"

func TestBudget(t *testing.T) {
	b := NewBudget(10, 15)
	take := func(want bool, size int64, owners ...string) (release func()) {
		t.Helper()
		release, ok := b.Take(size, owners...)
		if ok != want {
			t.Fatalf("Take(%d, %v) = %t with %d taken, want %t", size, owners, ok, b.Used(), want)
		}
		return release
	}
	a := take(true, 10, "a")
	take(false, 1, "a")      // a has none left
	take(false, 1, "b", "a") // nor does a request of a and b
	take(false, 6, "b")      // the total has 5 left
	both := take(true, 5, "b", "c")
	if b.Used() != 15 {
		t.Errorf("Used() = %d, want 15: a request of two owners counts once", b.Used())
	}
	take(false, 1, "d")
	a()
	take(false, 6, "b")
	both()
	if b.Used() != 0 || len(b.by) != 0 {
		t.Errorf("after every release %d is taken by %v, want nothing", b.Used(), b.by)
	}
	take(true, 10, "b")()

	var none *Budget
	if release, ok := none.Take(1<<40, "a"); !ok {
		t.Error("a nil budget refused")
	} else {
		release()
	}
}
