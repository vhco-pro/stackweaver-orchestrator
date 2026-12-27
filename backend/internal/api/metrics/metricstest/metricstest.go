// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package metricstest reads the metrics endpoint the way a scraper does, for the tests of the
// packages that feed it.
package metricstest

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

// Families are the metric families of one scrape by name.
type Families map[string]*dto.MetricFamily

// Scrape reads /metrics from h and fails the test unless it answers 200 with a readable exposition.
func Scrape(t testing.TB, h http.Handler) Families {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", http.NoBody))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /metrics answered %d: %s", w.Code, w.Body)
	}
	return Parse(t, w.Body)
}

// Parse reads an exposition in the text format.
func Parse(t testing.TB, r io.Reader) Families {
	t.Helper()
	parser := expfmt.NewTextParser(model.UTF8Validation)
	families, err := parser.TextToMetricFamilies(r)
	if err != nil {
		t.Fatalf("reading the exposition: %v", err)
	}
	return families
}

// Value is the value of the series of family name with exactly labels, given as name and value in
// turn: a counter's or gauge's value, a histogram's count. The second result says whether the series
// is there.
func (f Families) Value(name string, labels ...string) (float64, bool) {
	want := map[string]string{}
	for i := 0; i+1 < len(labels); i += 2 {
		want[labels[i]] = labels[i+1]
	}
	for _, m := range f[name].GetMetric() {
		if !hasLabels(m, want) {
			continue
		}
		switch {
		case m.GetCounter() != nil:
			return m.GetCounter().GetValue(), true
		case m.GetGauge() != nil:
			return m.GetGauge().GetValue(), true
		case m.GetHistogram() != nil:
			return float64(m.GetHistogram().GetSampleCount()), true
		default:
			return m.GetUntyped().GetValue(), true
		}
	}
	return 0, false
}

// Gauges are the values of a family of gauges, by the values of their labels in the order of the
// labels' names, with a space between them.
func (f Families) Gauges(name string) map[string]float64 {
	out := map[string]float64{}
	for _, m := range f[name].GetMetric() {
		values := make([]string, 0, len(m.GetLabel()))
		for _, l := range m.GetLabel() {
			values = append(values, l.GetValue())
		}
		out[strings.Join(values, " ")] = m.GetGauge().GetValue()
	}
	return out
}

func hasLabels(m *dto.Metric, want map[string]string) bool {
	if len(m.GetLabel()) != len(want) {
		return false
	}
	for _, l := range m.GetLabel() {
		if v, ok := want[l.GetName()]; !ok || v != l.GetValue() {
			return false
		}
	}
	return true
}
