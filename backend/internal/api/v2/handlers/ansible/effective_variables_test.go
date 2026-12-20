// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"errors"
	"testing"

	"github.com/michielvha/stackweaver/core/services/variable"
)

// explanation builds a merge explanation; winners are marked from the order given, last writer wins
// unless the entry says otherwise.
func explanation(entries ...variable.ExplainedVariable) *variable.AnsibleVariableExplanation {
	return &variable.AnsibleVariableExplanation{Entries: entries}
}

func TestEffectiveVariablesMeta_MasksSensitiveValues(t *testing.T) {
	e := explanation(
		variable.ExplainedVariable{Key: "token", Value: "s3cret", Source: variable.SourceTemplateVariable, SourceID: "var-1", Sensitive: true, Wins: true, OverriddenBy: -1},
		variable.ExplainedVariable{Key: "region", Value: "eu", Source: variable.SourceTemplateExtraVars, Wins: true, OverriddenBy: -1},
	)
	meta := effectiveVariablesMeta(e, func(string) bool { return true })
	if !meta.Complete || meta.Withheld || meta.Reason != nil {
		t.Fatalf("meta = %+v, want complete and nothing withheld", meta)
	}
	for _, entry := range meta.Entries {
		switch entry.Name {
		case "token":
			if entry.Value != nil || !entry.Sensitive {
				t.Fatalf("a sensitive value left the server: %+v", entry)
			}
		case "region":
			if entry.Value != "eu" {
				t.Fatalf("region = %+v", entry)
			}
		}
	}
}

func TestEffectiveVariablesMeta_WithholdsEveryNameOfAnUnreadableSet(t *testing.T) {
	e := explanation(
		variable.ExplainedVariable{Key: "region", Value: "a", Source: variable.SourceVariableSet, SourceID: "varset-hidden", SourceName: "hidden", OverriddenBy: 2},
		variable.ExplainedVariable{Key: "keep", Value: "k", Source: variable.SourceVariableSet, SourceID: "varset-open", SourceName: "open", Wins: true, OverriddenBy: -1},
		variable.ExplainedVariable{Key: "region", Value: "x", Source: variable.SourceTemplateExtraVars, Wins: true, OverriddenBy: -1},
		variable.ExplainedVariable{Key: "keep", Value: "k2", Source: variable.SourceTemplateVariable, SourceID: "var-2", OverriddenBy: 1},
	)
	meta := effectiveVariablesMeta(e, func(id string) bool { return id != "varset-hidden" })
	if !meta.Withheld {
		t.Fatal("withheld is false although a set was unreadable")
	}
	for _, entry := range meta.Entries {
		if entry.Name == "region" {
			t.Fatalf("an entry for a name the unreadable set defines was returned: %+v", entry)
		}
	}
	if len(meta.Entries) != 2 {
		t.Fatalf("entries = %+v, want both keep entries", meta.Entries)
	}
	loser := meta.Entries[1]
	if loser.Wins || loser.OverriddenBy == nil || loser.OverriddenBy.Source != string(variable.SourceVariableSet) || loser.OverriddenBy.SourceName == nil || *loser.OverriddenBy.SourceName != "open" {
		t.Fatalf("the overridden entry does not name its winner: %+v", loser)
	}
}

func TestEffectiveVariablesMeta_ReportsAnIncompletePreview(t *testing.T) {
	e := explanation(variable.ExplainedVariable{Key: "a", Value: 1, Source: variable.SourceTemplateExtraVars, Wins: true, OverriddenBy: -1})
	e.LookupErrors = []variable.LookupError{{Source: variable.SourceVariableSet, Err: errors.New("connection refused on 10.0.0.5")}}
	meta := effectiveVariablesMeta(e, func(string) bool { return true })
	if meta.Complete || meta.Reason == nil {
		t.Fatalf("meta = %+v, want incomplete with a reason", meta)
	}
	if *meta.Reason != "the project's variable sets could not be read" {
		t.Fatalf("reason = %q; it must name the source without the internal error", *meta.Reason)
	}
}
