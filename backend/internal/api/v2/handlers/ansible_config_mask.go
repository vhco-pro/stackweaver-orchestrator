// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"regexp"
	"slices"
	"strings"

	"github.com/michielvha/stackweaver/core/services/ansible"
)

const configMask = "********"

var (
	configSection   = regexp.MustCompile(`^\[([\w.-]+)\]$`)
	configOption    = regexp.MustCompile(`^([\w.-]+)[ \t]*[=:](.*)$`)
	safeConfigValue = regexp.MustCompile(`^(?i:[0-9]{1,6}|true|false|yes|no|on|off|implicit|explicit|smart|replace|merge|linear|free|host_pinned|debug|ssh|paramiko|local|sudo|su|doas|json|yaml|sftp|scp|piped)$`)
)

func hasMaskedConfigValue(content string) bool {
	for line := range strings.SplitSeq(content, "\n") {
		line = strings.TrimSpace(line)
		if line == configMask || ansible.StoredConfigOptionValue(line) == configMask {
			return true
		}
	}
	return false
}

// Only options with scalar values from a known set can be shown to readers.
var safeConfigOptions = map[string][]string{
	"defaults":              strings.Fields("any_errors_fatal callback_result_format command_warnings deprecation_warnings display_args_to_stdout display_ok_hosts display_skipped_hosts error_on_undefined_vars fact_caching_timeout force_color force_handlers forks gather_timeout gathering hash_behaviour host_key_checking jinja2_native max_diff_size nocolor nocows poll_interval remote_port retry_files_enabled strategy system_warnings timeout transport verbosity"),
	"privilege_escalation":  {"become", "become_ask_pass", "become_method"},
	"connection":            {"pipelining"},
	"ssh_connection":        {"host_key_checking", "pipelining", "retries", "timeout", "transfer_method", "usetty"},
	"persistent_connection": {"command_timeout", "connect_retry_timeout", "connect_timeout"},
	"inventory":             {"any_unparsed_is_failed", "cache", "cache_timeout", "unparsed_is_failed"},
	"diff":                  {"always", "context"},
	"galaxy":                {"disable_gpg_verify", "display_progress", "ignore_certs", "server_timeout"},
}

// maskAnsibleConfig preserves the file's structure and recognized scalar values. Comments and
// continuations can contain any value, so readers do not see their text.
func maskAnsibleConfig(content string) string {
	var out strings.Builder
	var options []string
	for line := range strings.SplitSeq(strings.TrimSuffix(content, "\n"), "\n") {
		line = strings.TrimRight(line, " \t\r")
		text := strings.TrimLeft(line, " \t")
		switch {
		case text == "":
		case strings.HasPrefix(text, "#") || strings.HasPrefix(text, ";"):
			continue
		case text != line:
			if strings.HasPrefix(text, "[") {
				// An indented header can also start a new section.
				options = nil
			}
			out.WriteString("  " + configMask)
		case strings.HasPrefix(text, "["):
			options = nil
			if match := configSection.FindStringSubmatch(text); match != nil {
				options = safeConfigOptions[match[1]]
				if strings.HasPrefix(match[1], "galaxy_server.") {
					options = []string{"timeout", "validate_certs"}
				}
			} else {
				text = configMask
			}
			out.WriteString(text)
		default:
			match := configOption.FindStringSubmatch(text)
			if match == nil {
				out.WriteString(configMask)
				break
			}
			key, value := match[1], strings.TrimSpace(match[2])
			if !slices.Contains(options, strings.ToLower(key)) || !safeConfigValue.MatchString(value) {
				value = configMask
			}
			out.WriteString(key + " = " + value)
		}
		out.WriteByte('\n')
	}
	return out.String()
}
