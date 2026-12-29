// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/michielvha/stackweaver/backend/internal/services/platformadmin"
	"github.com/michielvha/stackweaver/core/models"
)

func TestWelcomePick(t *testing.T) {
	withSetting := func(variant platformadmin.WelcomeVariant, intn func(int) int) *AccountWelcomeHandler {
		h := NewAccountWelcomeHandler(nil, nil, platformadmin.NewService(nil, nil, nil, platformadmin.Config{WelcomeVariant: variant}))
		if intn != nil {
			h.intn = intn
		}
		return h
	}

	t.Run("each draw gives its presentation", func(t *testing.T) {
		var got []string
		for i := range 3 {
			variant, drawn := withSetting("", func(int) int { return i }).pick()
			if !drawn {
				t.Errorf("draw %d is not marked as drawn", i)
			}
			got = append(got, variant)
		}
		if !slices.Equal(got, models.WelcomeVariants()) {
			t.Errorf("draws gave %v", got)
		}
	})

	t.Run("the chances are equal", func(t *testing.T) {
		// A fixed seed, so the test cannot fail by chance.
		h := withSetting(platformadmin.WelcomeVariantRotate, rand.New(rand.NewPCG(1685, 1)).IntN) //nolint:gosec // G404: a seeded draw, so the test repeats
		counts := map[string]int{}
		for range 3000 {
			variant, _ := h.pick()
			counts[variant]++
		}
		for _, variant := range models.WelcomeVariants() {
			if n := counts[variant]; n < 900 || n > 1100 {
				t.Errorf("%s came up %d times in 3000", variant, n)
			}
		}
	})

	t.Run("a fixed presentation is not drawn", func(t *testing.T) {
		variant, drawn := withSetting(models.WelcomeVariantTakesShape, func(int) int { return 0 }).pick()
		if variant != models.WelcomeVariantTakesShape || drawn {
			t.Errorf("pick = %q, %v", variant, drawn)
		}
	})
}
