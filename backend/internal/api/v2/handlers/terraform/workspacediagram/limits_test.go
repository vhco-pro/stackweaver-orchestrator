// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package workspacediagram

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vhco-pro/stackgraph/pkg/mapping"
)

// hostileStates are valid states within every size limit that are made to cost far more than their size.
var hostileStates = map[string]func() string{
	// One attribute names an identifier two million times, and the resource records close to 100,000
	// dependencies: patterns that leave out some of the keys of ten nested modules.
	"a field with two million values": func() string {
		var subnets, needs []string
		pattern := func(keys func(level int) string) string {
			var path strings.Builder
			for level := range 10 {
				fmt.Fprintf(&path, "module.m%d%s.", level, keys(level))
			}
			return strings.TrimSuffix(path.String(), ".")
		}
		for i := range 1024 {
			module := pattern(func(level int) string { return fmt.Sprintf("[%d]", i>>level&1) })
			subnet := awsResource("aws_subnet", "a", fmt.Sprintf(`{"attributes":{"id":"s%d"}}`, i))
			subnets = append(subnets, fmt.Sprintf(`{"module":%q,%s`, module, subnet[1:]))
		}
		for first := range 10 {
			for second := range first {
				for third := range second {
					for keys := range 8 {
						// Each pattern names 128 of the subnets.
						if len(needs) == 760 {
							break
						}
						at := map[int]int{first: keys & 1, second: keys >> 1 & 1, third: keys >> 2}
						needs = append(needs, fmt.Sprintf("%q", pattern(func(level int) string {
							if key, kept := at[level]; kept {
								return fmt.Sprintf("[%d]", key)
							}
							return ""
						})+".aws_subnet.a"))
					}
				}
			}
		}
		user := awsResource("aws_instance", "b", `{"attributes":{"subnet_id":[`+strings.Repeat(`"s1",`, 2_000_000)+`"s2"]},"dependencies":[`+strings.Join(needs, ",")+`]}`)
		return hostile(append(subnets, user)...)
	},
	"a field with a million different values": func() string {
		var values strings.Builder
		for i := range 1_000_000 {
			fmt.Fprintf(&values, `"x%d",`, i)
		}
		return hostile(awsResource("aws_instance", "b", `{"attributes":{"subnet_ids":[`+values.String()+`"y"]}}`))
	},
	// Every group names every other one: four million references.
	"a mesh of security groups": func() string {
		var ids, instances []string
		for i := range 2000 {
			ids = append(ids, fmt.Sprintf(`"%d"`, i))
		}
		all := strings.Join(ids, ",")
		for i := range 2000 {
			instances = append(instances, fmt.Sprintf(`{"index_key":%d,"attributes":{"id":"%d","security_groups":[%s]}}`, i, i, all))
		}
		return hostile(awsResource("aws_security_group", "g", strings.Join(instances, ",")))
	},
	// One identifier names 1,900 resources and is used 100,000 times.
	"one identifier for many resources": func() string {
		var groups, users []string
		for i := range 1900 {
			groups = append(groups, fmt.Sprintf(`{"index_key":%d,"attributes":{"id":"same"}}`, i))
		}
		for i := range 90 {
			var rules []string
			for range 1000 {
				rules = append(rules, `{"security_groups":["same"]}`)
			}
			users = append(users, fmt.Sprintf(`{"index_key":%d,"attributes":{"id":"u%d","ingress":[%s]}}`, i, i, strings.Join(rules, ",")))
		}
		return hostile(awsResource("aws_security_group", "g", strings.Join(groups, ",")), awsResource("aws_default_security_group", "u", strings.Join(users, ",")))
	},
	"a dependency of thirty million characters": func() string {
		return hostile(awsResource("aws_instance", "b", `{"attributes":{},"dependencies":["`+strings.Repeat("a.", 15_000_000)+`a"]}`))
	},
	"blocks in blocks": func() string {
		return hostile(awsResource("aws_instance", "b", `{"attributes":{"vpc_config":`+strings.Repeat(`[`, 9_000)+strings.Repeat(`]`, 9_000)+`}}`))
	},
}

func awsResource(kind, name, instances string) string {
	return fmt.Sprintf(`{"mode":"managed","type":%q,"name":%q,"provider":"provider[\"registry.opentofu.org/hashicorp/aws\"]","instances":[%s]}`, kind, name, instances)
}

func hostile(resources ...string) string {
	return `{"version":4,"resources":[` + strings.Join(resources, ",") + `]}`
}

// TestLimitsRefuse reaches each limit of the work by itself, just past it and just within it.
func TestLimitsRefuse(t *testing.T) {
	groups := func(count int, attributes func(i int) string) string {
		instances := make([]string, count)
		for i := range instances {
			instances[i] = fmt.Sprintf(`{"index_key":%d,"attributes":{%s}}`, i, attributes(i))
		}
		return awsResource("aws_security_group", "g", strings.Join(instances, ","))
	}
	naming := func(count int) func(i int) string {
		return func(i int) string {
			names := make([]string, count)
			for j := range names {
				names[j] = fmt.Sprintf(`"g%d"`, (i+j+1)%1000)
			}
			return fmt.Sprintf(`"id":"g%d","security_groups":[%s]`, i, strings.Join(names, ","))
		}
	}
	values := func(count int) string {
		names := make([]string, count)
		for i := range names {
			names[i] = fmt.Sprintf(`"x%d"`, i)
		}
		return hostile(awsResource("aws_instance", "b", `{"attributes":{"subnet_ids":[`+strings.Join(names, ",")+`]}}`))
	}
	// Each user names one identifier, which a thousand groups share, in several attributes.
	shared := func(attributes ...string) string {
		users := make([]string, 1000)
		for i := range users {
			var named []string
			for _, name := range attributes {
				named = append(named, fmt.Sprintf(`%q:"same"`, name))
			}
			users[i] = fmt.Sprintf(`{"index_key":%d,"attributes":{%s}}`, i, strings.Join(named, ","))
		}
		return hostile(groups(1000, func(int) string { return `"id":"same"` }), awsResource("aws_instance", "u", strings.Join(users, ",")))
	}
	chain := func(each int) string {
		resources := make([]string, 0, 2000)
		for i := range 1000 {
			var needs []string
			for j := range each {
				needs = append(needs, fmt.Sprintf(`"terraform_data.t%d"`, (i+j)%1000))
			}
			resources = append(resources,
				awsResource("aws_ebs_volume", fmt.Sprintf("s%d", i), `{"attributes":{},"dependencies":[`+strings.Join(needs, ",")+`]}`),
				awsResource("terraform_data", fmt.Sprintf("t%d", i), `{"attributes":{}}`))
		}
		return hostile(resources...)
	}
	registry, err := mapping.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		state string
		want  error
	}{
		"identifiers within":        {values(maxFields), nil},
		"identifiers past":          {values(maxFields + 1), ErrLimit},
		"references within":         {hostile(groups(1000, naming(10))), nil},
		"references past":           {hostile(groups(1000, naming(11))), ErrLimit},
		"recorded lines within":     {chain(10), nil},
		"recorded lines past":       {chain(11), ErrLimit},
		"shared identifiers within": {shared("security_group_id", "security_group_ids", "security_groups", "vpc_security_group_ids"), nil},
		"shared identifiers past": {shared("security_group_id", "security_group_ids", "security_groups", "vpc_security_group_ids",
			"source_security_group_id", "referenced_security_group_id"), ErrLimit},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Project(t.Context(), []byte(test.state), registry); !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
		})
	}
}

func TestHostileStatesStayWithinTimeAndMemory(t *testing.T) {
	const allowed, slack, memory = 3 * time.Second, 2 * time.Second, 400 << 20
	registry, err := mapping.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for name, state := range hostileStates {
		t.Run(name, func(t *testing.T) {
			raw := []byte(state())
			if len(raw) > MaxBytes {
				t.Fatalf("the state has %d bytes", len(raw))
			}
			runtime.GC()
			var before runtime.MemStats
			runtime.ReadMemStats(&before)
			ctx, cancel := context.WithTimeout(t.Context(), allowed)
			defer cancel()
			done := make(chan error, 1)
			started := time.Now()
			go func() {
				_, err := Project(ctx, raw, registry)
				done <- err
			}()
			var peak uint64
			for {
				select {
				case err := <-done:
					took := time.Since(started)
					t.Logf("%d bytes: %v after %v, %d MiB at the peak", len(raw), err, took.Round(time.Millisecond), peak>>20)
					if err != nil && !errors.Is(err, ErrLimit) && !errors.Is(err, context.DeadlineExceeded) {
						t.Fatal(err)
					}
					if took > allowed+slack || peak > memory {
						t.Fatalf("took %v and %d MiB", took, peak>>20)
					}
					return
				case <-time.After(5 * time.Millisecond):
					var now runtime.MemStats
					runtime.ReadMemStats(&now)
					if now.HeapAlloc > before.HeapAlloc {
						peak = max(peak, now.HeapAlloc-before.HeapAlloc)
					}
					if peak > 2<<30 || time.Since(started) > 4*allowed {
						t.Fatalf("still running after %v with %d MiB", time.Since(started).Round(time.Second), peak>>20)
					}
				}
			}
		})
	}
}
