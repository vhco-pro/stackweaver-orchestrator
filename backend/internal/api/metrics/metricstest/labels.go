// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package metricstest

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// allowedValues says whether a label may have a value, given the route templates of the API.
type allowedValues func(value string, routes []string) bool

func oneOf(values ...string) allowedValues {
	return func(v string, _ []string) bool { return slices.Contains(values, v) }
}

func routeTemplate(v string, routes []string) bool {
	return v == "unmatched" || slices.Contains(routes, v)
}

var threeDigits = regexp.MustCompile(`^[1-5][0-9]{2}$`)

func statusCode(v string, _ []string) bool { return threeDigits.MatchString(v) }

var (
	methods    = oneOf("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "other")
	workKinds  = oneOf("tofu_run", "ansible_job", "work_item")
	poolKinds  = oneOf("hosted", "customer")
	capacities = oneOf("hosted", "customer", "unrouted")
)

// ServedLabels is every metric of the API's own with exactly the labels it has and the values they may
// have. Whoever the network lets reach the listener reads all of them, so a label never carries the
// name or the ID of anything a customer made. A new metric or label belongs here only when its values
// are a fixed set, and in the metrics table of the documentation as well.
var ServedLabels = map[string]map[string]allowedValues{
	"stackweaver_http_requests_total":             {"method": methods, "route": routeTemplate, "code": statusCode},
	"stackweaver_http_request_duration_seconds":   {"method": methods, "route": routeTemplate},
	"stackweaver_work":                            {"kind": workKinds, "state": oneOf("waiting", "reserved", "running"), "capacity": capacities},
	"stackweaver_work_oldest_waiting_age_seconds": {"kind": workKinds, "capacity": capacities},
	"stackweaver_launchers":                       {"kind": poolKinds, "status": oneOf("online", "busy", "offline", "error")},
	"stackweaver_launcher_slots_configured":       {"kind": poolKinds},
	"stackweaver_work_claims_total":               {"kind": workKinds, "outcome": oneOf("completed", "failed", "canceled", "requeued")},
	"stackweaver_usage_reconciler_closed_total":   {"kind": oneOf("plan", "apply", "ansible_job", "sync")},
	"stackweaver_storage_measure_failures_total":  {"kind": oneOf("state", "configuration", "logs", "artifacts", "cache", "registry", "snapshot")},
	"stackweaver_storage_oldest_snapshot_seconds": {},
	"stackweaver_metrics_collect_success":         {"collector": oneOf("work", "launchers")},
}

// standardPrefixes are the metrics of the library's own collectors.
var standardPrefixes = []string{"go_", "process_"}

var uuidAnywhere = regexp.MustCompile(`(?i)[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}`)

// LabelProblems is the guard: what in families is not allowed, for an API with routes in whose
// database seeded names are.
func LabelProblems(families Families, routes, seeded []string) []string {
	var problems []string
	problem := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	identifies := func(text string) bool {
		return uuidAnywhere.MatchString(text) || slices.ContainsFunc(seeded, func(name string) bool { return strings.Contains(text, name) })
	}
	for _, name := range slices.Sorted(maps.Keys(families)) {
		family := families[name]
		allowed, own := ServedLabels[name]
		if !own && !slices.ContainsFunc(standardPrefixes, func(p string) bool { return strings.HasPrefix(name, p) }) {
			problem("%s is not in the table of metrics", name)
		}
		if identifies(name) || identifies(family.GetHelp()) {
			problem("%s names something of a customer in its name or help: %s", name, family.GetHelp())
		}
		for _, series := range family.GetMetric() {
			labels := map[string]string{}
			for _, l := range series.GetLabel() {
				labels[l.GetName()] = l.GetValue()
				if identifies(l.GetName()) || identifies(l.GetValue()) {
					problem("%s{%s=%q} names something of a customer", name, l.GetName(), l.GetValue())
				}
			}
			if !own {
				continue
			}
			if got, want := slices.Sorted(maps.Keys(labels)), slices.Sorted(maps.Keys(allowed)); !slices.Equal(got, want) {
				problem("%s has the labels %v, want %v", name, got, want)
			}
			for label, value := range labels {
				if allow := allowed[label]; allow != nil && !allow(value, routes) {
					problem("%s{%s=%q} is not an allowed value", name, label, value)
				}
			}
		}
	}
	return problems
}
