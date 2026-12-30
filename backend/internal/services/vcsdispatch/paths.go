// Copyright (c) 2025 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

// Package vcsdispatch turns a change in a repository, delivered by a webhook or found by a poll,
// into the runs, snapshots, syncs and job launches it asks for.
package vcsdispatch

import (
	"encoding/json"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/michielvha/logger"
	"github.com/michielvha/stackweaver/core/models"
)

// Path filtering decides which workspaces a VCS change queues runs for. Four workspace
// settings feed the decision, mirroring the TFE contract:
//
//   - file_triggers_enabled - when false, every change triggers a run and all of the
//     path settings below are ignored.
//   - trigger_patterns      - glob patterns, relative to the repository root. When set
//     they are the only thing consulted; the working directory is NOT monitored too.
//     Mutually exclusive with trigger_prefixes (rejected at the API boundary).
//   - trigger_prefixes      - directory paths relative to the repository root, monitored
//     alongside the working directory.
//   - working_directory     - the fallback when neither list is set. Empty (or "/") means
//     the repository root, which matches any change. A workspace whose configuration a tool
//     generates uses its prepare directory instead: the generated working directory never
//     appears in a commit.
//
// Everything routes through WorkspaceAffected so a push, a pull request and a poll of either
// provider reach the same verdict for the same change (#678).

// Files are the repository paths a change touches. Complete is false when the list is missing or
// leaves some out, and then every workspace counts as affected.
type Files struct {
	Paths    []string
	Complete bool
}

// WorkspaceAffected reports whether a change triggers a workspace, applying the trigger settings
// documented above.
func WorkspaceAffected(workspace *models.Workspace, files Files) bool {
	if !files.Complete {
		return true
	}
	changedFiles := files.Paths
	// "Always trigger runs": the working directory and both trigger lists are ignored.
	if !workspace.FileTriggersEnabled {
		logger.Infof("Workspace %s - file triggers disabled, matching all changes", workspace.ID)
		return true
	}

	if patterns := decodeTriggerList(workspace.TriggerPatterns); len(patterns) > 0 {
		return workspaceMatchesPatterns(workspace, changedFiles, patterns)
	}

	prefixes := decodeTriggerList(workspace.TriggerPrefixes)

	// Monitored directories: the source directory plus every configured prefix. A root
	// entry ("" or "/") in either position means the whole repository is monitored.
	monitored := make([]string, 0, len(prefixes)+1)
	directory := sourceDirectory(workspace)
	if directory != "" {
		monitored = append(monitored, directory)
	} else if len(prefixes) == 0 {
		// Root-level workspace with no prefixes: any change in the repository counts.
		logger.Infof("Workspace %s - source directory is the repository root, matching all changes", workspace.ID)
		return len(changedFiles) > 0
	}
	for _, prefix := range prefixes {
		normalized := normalizeRepoPath(prefix)
		if normalized == "" {
			logger.Infof("Workspace %s - trigger prefix %q is the repository root, matching all changes", workspace.ID, prefix)
			return len(changedFiles) > 0
		}
		monitored = append(monitored, normalized)
	}

	// A file counts when it is one of the monitored paths or sits underneath one, so
	// "infra/prod" matches "infra/prod/main.tf" but not "infra/production/main.tf".
	for _, file := range changedFiles {
		normalizedFile := changedRepoPath(file)
		for _, dir := range monitored {
			if normalizedFile == dir || strings.HasPrefix(normalizedFile, dir+"/") {
				logger.Infof("Workspace %s - file %q matches monitored path %q", workspace.ID, file, dir)
				return true
			}
		}
	}

	logger.Infof("Workspace %s - no files match monitored paths %v", workspace.ID, monitored)
	return false
}

// sourceDirectory is the directory of the repository whose files make the workspace's configuration,
// empty for the root.
func sourceDirectory(workspace *models.Workspace) string {
	if workspace.PreparationTool == "" {
		return normalizeRepoPath(workspace.WorkingDirectory)
	}
	directory := normalizeRepoPath(workspace.PreparationDirectory)
	if directory == "" {
		return ""
	}
	if directory = path.Clean(directory); directory == "." {
		return ""
	}
	return directory
}

// workspaceMatchesPatterns reports whether any changed file matches any trigger pattern.
// Patterns are compiled once per call rather than once per file.
func workspaceMatchesPatterns(workspace *models.Workspace, changedFiles []string, patterns []string) bool {
	type compiledPattern struct {
		source     string
		expression *regexp.Regexp
	}
	compiled := make([]compiledPattern, 0, len(patterns))
	for _, pattern := range patterns {
		re, err := CompileTriggerPattern(pattern)
		if err != nil {
			// A pattern that cannot be compiled is skipped rather than treated as a
			// match-all, so a typo cannot silently queue runs for every change.
			logger.Warnf("Workspace %s - ignoring invalid trigger pattern %q: %v", workspace.ID, pattern, err)
			continue
		}
		compiled = append(compiled, compiledPattern{source: pattern, expression: re})
	}

	for _, file := range changedFiles {
		normalizedFile := changedRepoPath(file)
		for _, pattern := range compiled {
			if pattern.expression.MatchString(normalizedFile) {
				logger.Infof("Workspace %s - file %q matches trigger pattern %q", workspace.ID, file, pattern.source)
				return true
			}
		}
	}

	logger.Infof("Workspace %s - no files match trigger patterns %v", workspace.ID, patterns)
	return false
}

// CompileTriggerPattern translates a TFE-style glob into an anchored regular expression:
// "**" spans directory separators, "*" and "?" stay within a single path segment, and a
// trailing "/" means "everything under this directory". Go's regexp is RE2, so the result
// is linear-time no matter how many wildcards a pattern stacks.
func CompileTriggerPattern(pattern string) (*regexp.Regexp, error) {
	raw := strings.TrimSpace(pattern)
	glob := normalizeRepoPath(raw)
	if glob != "" && strings.HasSuffix(raw, "/") {
		// A pattern written as a directory means everything underneath it.
		glob += "/**"
	}

	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(glob); {
		c, width := utf8.DecodeRuneInString(glob[i:])
		i += width
		switch c {
		case '*':
			if i < len(glob) && glob[i] == '*' {
				i++
				// "**/" also matches zero directories, so "**/*.tf" covers "main.tf".
				if i < len(glob) && glob[i] == '/' {
					i++
					b.WriteString("(?s:.*/)?")
				} else {
					b.WriteString("(?s:.*)")
				}
			} else {
				b.WriteString("[^/]*")
			}
		case '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")

	return regexp.Compile(b.String())
}

// decodeTriggerList reads one of the JSON-array trigger columns, dropping blank entries.
// A column that is empty or malformed yields no entries, which leaves the workspace on
// its working-directory behaviour.
func decodeTriggerList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}

	var entries []string
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		logger.Warnf("Ignoring malformed trigger list %q: %v", raw, err)
		return nil
	}

	cleaned := make([]string, 0, len(entries))
	for _, entry := range entries {
		if strings.TrimSpace(entry) != "" {
			cleaned = append(cleaned, entry)
		}
	}
	return cleaned
}

// normalizeRepoPath trims configured rules and removes their repository-root marker.
func normalizeRepoPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	trimmed = changedRepoPath(trimmed)
	return strings.TrimSuffix(trimmed, "/")
}

// changedRepoPath removes the root marker some providers use while preserving the name.
func changedRepoPath(path string) string {
	return strings.TrimPrefix(strings.TrimPrefix(path, "/"), "./")
}

// NeedsFileList reports whether a path rule can narrow which pushes a resource receives.
func NeedsFileList(resource any) bool {
	switch value := resource.(type) {
	case *models.Workspace:
		if !value.FileTriggersEnabled {
			return false
		}
		if len(decodeTriggerList(value.TriggerPatterns)) > 0 {
			return true
		}
		prefixes := decodeTriggerList(value.TriggerPrefixes)
		if slices.ContainsFunc(prefixes, func(prefix string) bool { return normalizeRepoPath(prefix) == "" }) {
			return false
		}
		return sourceDirectory(value) != "" || len(prefixes) > 0
	case *models.AnsibleInventory:
		return normalizeRepoPath(value.InventoryPath) != ""
	case *models.AnsiblePlaybook:
		return playbookDirectory(value) != ""
	default:
		return true
	}
}

// InventoryAffected matches the inventory's path or a path below its directory.
func InventoryAffected(inventory *models.AnsibleInventory, files Files) bool {
	return affectsPath(normalizeRepoPath(inventory.InventoryPath), files)
}

// PlaybookAffected matches paths in the playbook's directory.
func PlaybookAffected(playbook *models.AnsiblePlaybook, files Files) bool {
	return affectsPath(playbookDirectory(playbook), files)
}

func playbookDirectory(playbook *models.AnsiblePlaybook) string {
	// Older registrations may still hold the path as entered.
	file := path.Clean(strings.TrimLeft(filepath.ToSlash(playbook.PlaybookPath), "/"))
	lastSlash := strings.LastIndexByte(file, '/')
	if lastSlash < 0 {
		return ""
	}
	return file[:lastSlash]
}

func affectsPath(rule string, files Files) bool {
	if !files.Complete {
		return true
	}
	if rule == "" {
		return len(files.Paths) > 0
	}
	return slices.ContainsFunc(files.Paths, func(file string) bool {
		path := changedRepoPath(file)
		return path == rule || strings.HasPrefix(path, rule+"/")
	})
}
