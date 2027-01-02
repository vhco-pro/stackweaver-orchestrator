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

// Table is every metric a process may serve, with exactly the labels it has and the values they may have.
type Table map[string]map[string]allowedValues

// ServedLabels is every metric of the API's own with exactly the labels it has and the values they may
// have. Whoever the network lets reach the listener reads all of them, so a label never carries the
// name or the ID of anything a customer made. A new metric or label belongs here only when its values
// are a fixed set, and in the metrics table of the documentation as well.
var ServedLabels = Table{
	"stackweaver_http_requests_total":             {"method": methods, "route": routeTemplate, "code": statusCode},
	"stackweaver_http_request_duration_seconds":   {"method": methods, "route": routeTemplate},
	"stackweaver_work":                            {"kind": workKinds, "state": oneOf("waiting", "reserved", "running"), "capacity": capacities},
	"stackweaver_work_oldest_waiting_age_seconds": {"kind": workKinds, "capacity": capacities},
	"stackweaver_launchers":                       {"kind": poolKinds, "status": oneOf("online", "busy", "offline", "error")},
	"stackweaver_launcher_slots_configured":       {"kind": poolKinds},
	"stackweaver_work_claims_total":               {"kind": workKinds, "outcome": oneOf("completed", "failed", "canceled", "requeued")},
	"stackweaver_work_queue_duration_seconds":     {"kind": workKinds},
	"stackweaver_usage_reconciler_closed_total":   {"kind": oneOf("plan", "apply", "ansible_job", "sync")},
	"stackweaver_storage_measure_failures_total":  {"kind": oneOf("state", "configuration", "logs", "artifacts", "cache", "registry", "snapshot")},
	"stackweaver_storage_oldest_snapshot_seconds": {},
	"stackweaver_storage_requests_total":          {"operation": oneOf("read", "write", "stat", "delete", "other"), "result": oneOf("ok", "not_found", "conflict", "error")},
	"stackweaver_vcs_requests_total": {
		"provider": oneOf("git", "github", "gitlab", "bitbucket", "azure_devops", "other"),
		"result":   oneOf("ok", "auth", "rate_limited", "not_found", "server", "network", "host_key", "certificate", "address_refused", "other"),
	},
	"stackweaver_schema_version":          {},
	"stackweaver_metrics_collect_success": {"collector": oneOf("work", "launchers")},
}

var (
	engines = oneOf("tofu", "ansible", "other")
	// release is what an image build stamps.
	release = func(v string, _ []string) bool { return v == "unknown" || semver.MatchString(v) }
	semver  = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9a-z.]+)?$`)
)

// OrchestratorLabels are the metrics of the orchestrator, for one with these loops and operations.
func OrchestratorLabels(loops, operations []string) Table {
	return Table{
		"stackweaver_orchestrator_info":                                 {"version": release},
		"stackweaver_orchestrator_state":                                {"state": oneOf("starting", "running", "stopping", "stalled")},
		"stackweaver_orchestrator_loop_last_progress_timestamp_seconds": {"loop": oneOf(loops...)},
		"stackweaver_orchestrator_loop_active":                          {"loop": oneOf(loops...)},
		"stackweaver_orchestrator_runs_considered_total":                {"outcome": oneOf("stamped", "unchanged", "not_stamped", "skipped_gone", "error")},
		"stackweaver_orchestrator_routing_queue_duration_seconds":       {},
		"stackweaver_orchestrator_work_failed_total":                    {"kind": workKinds, "reason": oneOf("timeout", "pool_deleted")},
		"stackweaver_orchestrator_work_recovered_total":                 {"action": oneOf("queue_dispatch_released", "poolless_job_stamped")},
		"stackweaver_orchestrator_errors_total":                         {"operation": oneOf(operations...)},
		"stackweaver_vcs_requests_total":                                ServedLabels["stackweaver_vcs_requests_total"],
		"stackweaver_schema_version":                                    {},
	}
}

// LauncherLabels are the metrics of a launcher.
var LauncherLabels = Table{
	"stackweaver_launcher_info":                             {"driver": oneOf("inprocess", "container", "kubernetes"), "version": release},
	"stackweaver_launcher_slots":                            {},
	"stackweaver_launcher_slots_occupied":                   {},
	"stackweaver_launcher_capacity_offered":                 {},
	"stackweaver_launcher_acquisitions_total":               {"engine": engines, "outcome": oneOf("placed", "not_started", "startup_failed", "driver_unavailable", "place_failed")},
	"stackweaver_launcher_claim_duration_seconds":           {"engine": engines},
	"stackweaver_launcher_placement_duration_seconds":       {"engine": engines},
	"stackweaver_launcher_heartbeats_total":                 {"result": oneOf("answered", "http_error", "timeout", "other_error")},
	"stackweaver_launcher_last_heartbeat_timestamp_seconds": {},
}

// standardPrefixes are the metrics of the library's own collectors.
var standardPrefixes = []string{"go_", "process_"}

var uuidAnywhere = regexp.MustCompile(`(?i)[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}`)

// LabelProblems is the guard: what in families is not allowed, for an API with routes in whose
// database seeded names are.
func LabelProblems(families Families, routes, seeded []string) []string {
	return ServedLabels.Problems(families, routes, seeded)
}

// Problems is what in families the table does not allow, for a process that works with seeded names.
func (table Table) Problems(families Families, routes, seeded []string) []string {
	var problems []string
	problem := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	identifies := func(text string) bool {
		return uuidAnywhere.MatchString(text) || slices.ContainsFunc(seeded, func(name string) bool { return strings.Contains(text, name) })
	}
	for _, name := range slices.Sorted(maps.Keys(families)) {
		family := families[name]
		allowed, own := table[name]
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
