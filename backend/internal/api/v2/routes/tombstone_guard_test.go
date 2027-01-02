// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package routes

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const tombstoneTables = "workspaces|projects|organizations|ansible_playbooks|ansible_job_templates|ansible_schedules|ansible_inventories|ansible_inventory_sources|ansible_credentials|work_items|agent_pools|variable_sets|modules|providers|notification_configurations|ansible_notification_templates|ansible_workflows"

var (
	tombstoneSQLTable   = regexp.MustCompile(`(?i)\b(?:from|join)\s+"?(` + tombstoneTables + `)\b"?`)
	tombstoneGORMTable  = regexp.MustCompile(`(?i)^"?\b(workspaces|projects|organizations)\b"?($|\s)`)
	tombstoneAlias      = regexp.MustCompile(`(?i)^\s+(?:as\s+)?([a-z_][a-z_0-9]*)\b`)
	tombstoneSQLKeyword = regexp.MustCompile(`(?i)^(on|where|using|join|left|right|inner|outer|full|cross|group|order|limit|union|for|and|or|returning|except|intersect|offset)$`)
)

func unscopedTombstoneSQL(sql string) []string {
	var missing []string
	for _, match := range tombstoneSQLTable.FindAllStringSubmatchIndex(sql, -1) {
		table := sql[match[2]:match[3]]
		alias := table
		if m := tombstoneAlias.FindStringSubmatch(sql[match[1]:]); m != nil && !tombstoneSQLKeyword.MatchString(m[1]) {
			alias = m[1]
		}
		reference := `\b` + regexp.QuoteMeta(alias) + `\.`
		if alias == table && len(tombstoneSQLTable.FindAllStringIndex(sql, 2)) == 1 {
			reference = `(?:` + reference + `|(?:^|[^.\w]))`
		}
		predicate := `(?i)` + reference + `deleted_at\s+is\s+null\b`
		switch strings.ToLower(table) {
		case "workspaces", "projects", "organizations":
			if regexp.MustCompile(predicate).MatchString(sql) {
				continue
			}
		}
		if strings.Contains(sql, liveScopeMarker(table, alias)) {
			continue
		}
		missing = append(missing, table)
	}
	return missing
}

func scopedTombstoneDelete(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Delete" || len(call.Args) == 0 {
		return false
	}
	arg := call.Args[0]
	if addr, ok := arg.(*ast.UnaryExpr); ok && addr.Op == token.AND {
		arg = addr.X
	}
	lit, ok := arg.(*ast.CompositeLit)
	if !ok {
		return false
	}
	model, ok := lit.Type.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	switch model.Sel.Name {
	case "Workspace", "Project", "Organization":
	default:
		return false
	}
	for receiver := sel.X; ; {
		link, ok := receiver.(*ast.CallExpr)
		if !ok {
			return true
		}
		method, ok := link.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if method.Sel.Name == "Unscoped" {
			return false
		}
		receiver = method.X
	}
}

func TestTombstoneGuardFixtures(t *testing.T) {
	for _, tt := range []struct {
		sql  string
		want int
	}{
		{`JOIN workspaces w ON w.id = r.workspace_id`, 1},
		{`JOIN workspaces w ON w.id = r.workspace_id AND w.deleted_at IS NULL`, 0},
		{`SELECT * FROM ansible_schedules`, 1},
		{`SELECT * FROM ansible_schedules s WHERE ` + liveScopeMarker("ansible_schedules", "s"), 0},
		{`FROM projects p JOIN workspaces w ON w.project_id = p.id AND w.deleted_at IS NULL`, 1},
	} {
		if got := len(unscopedTombstoneSQL(tt.sql)); got != tt.want {
			t.Errorf("%q has %d violations, want %d", tt.sql, got, tt.want)
		}
	}
	for _, tt := range []struct {
		expr string
		want int
	}{
		{`db.Table("workspaces").Scan(&rows)`, 1},
		{`db.Table("projects").Where("name = ?", name).Scan(&rows)`, 1},
		{`db.Table("organizations").Count(&n)`, 1},
		{`db.Table("workspaces w").Where("w.deleted_at IS NULL").Scan(&rows)`, 0},
	} {
		expr, err := parser.ParseExpr(tt.expr)
		if err != nil {
			t.Fatal(err)
		}
		sql := tombstoneTableSQL(expr.(*ast.CallExpr), make(map[*ast.CallExpr]bool))
		if got := len(unscopedTombstoneSQL(sql)); got != tt.want {
			t.Errorf("%q has %d violations, want %d", tt.expr, got, tt.want)
		}
	}
	for _, tt := range []struct {
		expr string
		want bool
	}{
		{`tx.Delete(&models.Project{}, "id = ?", id)`, true},
		{`tx.Unscoped().Delete(&models.Project{}, "id = ?", id)`, false},
		{`tx.Unscoped().Where("id = ?", id).Delete(&models.Workspace{})`, false},
		{`tx.Where("id = ?", id).Delete(&models.Organization{})`, true},
	} {
		expr, err := parser.ParseExpr(tt.expr)
		if err != nil {
			t.Fatal(err)
		}
		if got := scopedTombstoneDelete(expr.(*ast.CallExpr)); got != tt.want {
			t.Errorf("%q is a scoped delete = %t, want %t", tt.expr, got, tt.want)
		}
	}
}

func TestTombstoneHardDeletes(t *testing.T) {
	scanTombstoneSources(t, func(pos token.Position, function string, n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && function != "Tombstone" && scopedTombstoneDelete(call) {
			t.Errorf("%s uses a scoped delete of a tombstone model", pos)
		}
		return true
	})
}

// These statements must see physical rows, for example to preserve object
// references through a purge or to avoid treating a tombstoned owner as missing.
var physicalTombstoneReads = map[string]map[string]string{
	"backend/internal/api/v2/handlers/run_images.go:Delete": {
		"projects": "Restored workspaces still need the preparation images they selected while live.",
	},
	"core/repository/gpg_key.go:Delete": {
		"providers": "Every stored provider version protects the signing key it needs for installation.",
	},
	"core/storageverify/expected.go:workspaces": {
		"workspaces": "A restore brings retained rows back, so the storage check reports what their files are missing.",
		"projects":   "A restore brings retained rows back, so the storage check reports what their files are missing.",
	},
	"core/storageverify/expected.go:snapshots": {
		"ansible_playbooks": "A restore brings retained rows back, so the storage check reports what their files are missing.",
		"projects":          "A restore brings retained rows back, so the storage check reports what their files are missing.",
		"work_items":        "A restore brings retained rows back, so the storage check reports what their files are missing.",
	},
	"core/storageverify/expected.go:registry": {
		"modules":   "A restore brings retained rows back, so the storage check reports what their files are missing.",
		"providers": "A restore brings retained rows back, so the storage check reports what their files are missing.",
	},
	"core/storageverify/held.go:CheckHeld": {
		"workspaces": "A lock on a retained workspace returns with it, so the storage check reports its hold.",
		"projects":   "A lock on a retained workspace returns with it, so the storage check reports its hold.",
	},
	"core/storageverify/state_objects.go:CheckStateObjects": {
		"workspaces": "State objects of a retained workspace are known, not unseen.",
		"projects":   "State objects of a retained workspace are known, not unseen.",
	},
	"core/storageverify/state_objects.go:checkStateObjectPage": {
		"workspaces": "State objects of a retained workspace are known, not unseen.",
		"projects":   "State objects of a retained workspace are known, not unseen.",
	},
	"backend/cmd/api/storage_verify.go:validateScope": {
		"organizations": "A scope may name a retained row, whose files the storage check also covers.",
		"workspaces":    "A scope may name a retained row, whose files the storage check also covers.",
		"projects":      "A scope may name a retained row, whose files the storage check also covers.",
	},
	"backend/internal/services/storageusage/measurer.go:measureOrganizations": {
		"organizations": "Retained organizations still have stored bytes to measure.",
	},
	"backend/internal/services/storageusage/sizer.go:unsizedResources": {
		"projects":   "Retained projects still own objects that need sizing.",
		"workspaces": "Retained workspaces still own objects that need sizing.",
	},
	"core/repository/storage_quota.go:measureStorageKinds": {
		"ansible_playbooks": "Retained playbook snapshots still occupy storage.",
		"projects":          "Retained projects still own stored objects.",
		"workspaces":        "Retained workspaces still own stored objects.",
	},
	"core/repository/git_credential.go:checkGitCredentialConnection": {
		"projects":   "A grant outside the proposed connection scope may belong to a deleted project.",
		"workspaces": "Retained workspace grants still restrict which scope a credential can use.",
	},
	"core/repository/reservation.go:hostedInFlight": {
		"runs":         "A delete refuses executing work and cancels waiting work, so a count finds none under a deleted parent.",
		"ansible_jobs": "A delete refuses executing work and cancels waiting work, so a count finds none under a deleted parent.",
		"work_items":   "A delete refuses executing work and cancels waiting work, so a count finds none under a deleted parent.",
	},
	"core/repository/reservation.go:HostedQueueAt": {
		"runs":         "A delete refuses executing work and cancels waiting work, so a count finds none under a deleted parent.",
		"ansible_jobs": "A delete refuses executing work and cancels waiting work, so a count finds none under a deleted parent.",
		"work_items":   "A delete refuses executing work and cancels waiting work, so a count finds none under a deleted parent.",
	},
	"core/repository/tombstone.go:checkRestoredVCSReferences": {
		"workspaces": "Restore checks retained grants before making the workspace live.",
	},
	"core/repository/vcs_connection.go:UpdateScope": {
		"workspaces": "The connection scope edit locks live and retained references in workspace order.",
	},
	"backend/internal/api/v2/handlers/vcs_connection_narrowing.go:checkVCSConnectionUsers": {
		"projects":   "A deleted project can retain references that count toward a narrowing conflict.",
		"workspaces": "Retained references count toward a narrowing conflict.",
	},
	"backend/cmd/orchestrator/main.go:sweepSyncsOfDeletedPools": {
		"agent_pools": "Only physically absent pools are orphaned.",
	},
	"backend/internal/api/metrics/work.go:grouped": {
		"agent_pools": "Transport metrics attribute existing placements even before reconciliation.",
	},
	"backend/internal/api/v2/handlers/runner_agent_startup_failure.go:updateRunnerAfterClaim": {
		"work_items": "Runner capacity reconciliation counts every outstanding placement.",
	},
	"backend/internal/services/cachejanitor/janitor.go:selectEvictions": {
		"agent_pools": "The storage janitor must see retained pool references.",
	},
	"backend/internal/services/terraform/project_move_blockers.go:ProjectMoveBlockers": {
		"work_items": "An outstanding snapshot blocks the move until it settles, regardless of its stored project.",
	},
	"backend/internal/services/schema/steps.go:attachProjectOwnedSets": {
		"variable_sets": "Upgrade backfills legacy attachments on stored rows.",
	},
	"backend/internal/services/schema/steps.go:backfillInventoryMemberships": {
		"ansible_inventories": "Upgrade classifies physical inventory links, including links retained for restore.",
	},
	"backend/internal/services/schema/steps.go:backfillJobPlaybookNames": {
		"ansible_playbooks": "Upgrade fills display names in retained job history.",
	},
	"backend/internal/services/schema/steps.go:consolidateTemplateSchedules": {
		"ansible_job_templates": "Legacy schedules are migrated only for a live joined project.",
		"ansible_schedules":     "The legacy schedule migration checks for prior copies.",
	},
	"backend/internal/services/schema/steps.go:copyJobCredentials": {
		"ansible_credentials": "Upgrade preserves legacy credential links.",
	},
	"backend/internal/services/schema/steps.go:copyTemplateCredentials": {
		"ansible_job_templates": "Upgrade preserves legacy template credential links.",
		"ansible_credentials":   "Upgrade preserves legacy template credential links.",
	},
	"backend/internal/services/schema/steps.go:deleteOrphanedWorkItems": {
		"work_items":    "The one-time orphan cleanup needs to inspect physical ownership.",
		"organizations": "Retained owners are not orphans.",
		"projects":      "Retained owners are not orphans.",
	},
	"backend/internal/services/schema/steps.go:keylessAzureSources": {
		"ansible_inventory_sources": "Upgrade repairs stored legacy source options.",
	},
	"backend/internal/services/schema/steps.go:sealNotificationConfigs": {
		"ansible_notification_templates": "Upgrade seals stored secrets including those retained for restore.",
	},
	"backend/internal/services/schema/steps.go:widenSharedCredentials": {
		"organizations":             "Upgrade also keeps the default project's credentials shared in organizations retained for restore.",
		"ansible_credentials":       "Upgrade preserves legacy credential associations.",
		"ansible_inventories":       "Upgrade reads all legacy credential associations.",
		"ansible_inventory_sources": "Upgrade reads all legacy credential associations.",
		"ansible_job_templates":     "Upgrade reads all legacy credential associations.",
		"projects":                  "Upgrade resolves legacy ownership for all credential associations.",
	},
	"core/models/hosted_pool.go:hostedPoolInsert": {
		"agent_pools": "The existence and name checks are bounded to the live organization being provisioned.",
	},
	"core/models/migrate.go:EnsureOrganizationNameUniqueness": {
		"organizations": "A tombstoned organization's name stays reserved.",
	},
	"core/models/work_item_capture.go:migrateActiveCaptureIndexOnce": {
		"work_items": "The upgrade reconciles all rows covered by a unique index.",
	},
	"core/models/workspace_names.go:workspaceOrganizationDDL": {
		"projects": "The ownership trigger copies the stored organization on every write.",
	},
	"core/models/workspace_names.go:EnsureWorkspaceNamesInOrganization": {
		"projects": "The ownership backfill copies the stored organization for every workspace.",
	},
	"core/repository/object_disposal.go:registryPrefixCanBeDisposed": {
		"organizations": "Retained owners still protect their registry namespaces from disposal.",
	},
	"core/repository/agent_pool_policy.go:DeleteLocked": {
		"projects":   "Pool removal locks physical project references before removing links.",
		"workspaces": "Pool removal locks physical workspace references before removing links.",
	},
	"core/repository/ansible_credential.go:lockCredential": {
		"organizations":       "Serializes credential writes with physical organization removal.",
		"ansible_credentials": "Resolves the organization row to lock before taking the credential lock.",
	},
	"core/repository/ansible_credential.go:checkTemplateSets": { //nolint:gosec // G101: a function name, not a credential
		"ansible_credentials": "Checks a template's stored credential set, as ListCredentials and the set check read it.",
	},
	"core/repository/ansible_playbook.go:lockCredentialSet": { //nolint:gosec // G101: a function name, not a credential
		"ansible_credentials": "Locks every credential of a template's stored set, so an edit or delete of one waits.",
	},
	"core/repository/ansible_credential_type.go:lockCredentialType": {
		"organizations": "Serializes credential type writes with physical organization removal.",
	},
	"core/repository/ansible_credential_type.go:refuseTypeInUse": { //nolint:gosec // G101: a table name and guard rationale.
		"ansible_credentials": "Retained credentials still prevent removal of their type.",
	},
	"core/models/agent_pool_foreign_sets_migrate.go:migrateForeignPoolSets": {
		"agent_pools": "Startup compares the stored owners of a pool policy row, also those of kept resources.",
		"projects":    "Startup compares the stored owners of a pool policy row, also those of kept resources.",
		"workspaces":  "Startup compares the stored owners of a pool policy row, also those of kept resources.",
	},
	"core/repository/ansible_inventory.go:CancelFileSyncsOfDetachedInventories": {
		"organizations": "Locks the parent before removing a connection and detaching its physical references.",
	},
	"core/repository/ansible_inventory.go:ForceDelete": {
		"ansible_job_templates": "Inventory removal orders locks on all physical template references.",
		"ansible_schedules":     "Inventory removal cleans up physical schedule references.",
		"ansible_workflows":     "Inventory removal orders locks on all physical workflow references.",
	},
	"core/repository/ansible_inventory.go:lockInventoryOrganization": {
		"organizations":       "Locks the organization before a mutation of its inventory graph.",
		"ansible_inventories": "Resolves the physical inventory to its organization for lock ordering.",
	},
	"core/repository/ansible_inventory_source.go:Delete": {
		"ansible_inventories": "Locks the physical parent before removing the source.",
	},
	"core/repository/ansible_inventory_source.go:UpdateLocked": {
		"ansible_inventories": "Locks the physical parent before a source mutation.",
	},
	"core/repository/ansible_job.go:lockTemplateJobs": {
		"organizations":         "Physical removal orders the organization lock before the job locks.",
		"projects":              "Physical removal resolves the template's owning organization.",
		"ansible_job_templates": "Physical removal locks the jobs of the template.",
	},
	"core/repository/ansible_playbook.go:DeleteWithJobs": {
		"ansible_schedules": "Physical template removal locks every schedule that references the template.",
	},
	"core/repository/ansible_job.go:DeleteByTemplateID": {
		"organizations":         "Locks the organization before removing jobs and their credential links.",
		"projects":              "Resolves physical ownership to order the locks for removal.",
		"ansible_job_templates": "Resolves physical ownership to order the locks for removal.",
	},
	"core/repository/ansible_playbook.go:PlaybookInventoryProjects": {
		"ansible_job_templates": "A kept template runs the edited playbook again once its project is restored, so its inventory counts.",
		"ansible_inventories":   "A kept inventory is run on again once its project is restored, so its project counts.",
	},
	"core/repository/ansible_playbook.go:ForceDelete": {
		"ansible_job_templates": "Playbook removal orders locks on its physical template references.",
		"ansible_schedules":     "Playbook removal cleans up physical schedule references.",
	},
	"core/repository/delete_storage.go:recordedRegistryKeys": {
		"modules":   "Kept module versions still protect registry objects.",
		"providers": "Kept provider versions still protect registry objects.",
	},
	"core/repository/delete_storage.go:registryPrefixes": {
		"organizations": "Retained organizations still protect their registry prefixes.",
	},
	"core/repository/live_scope.go:liveSchedule": {
		"ansible_inventories": "The same expression applies the inventory and project predicates to this join.",
	},
	"core/repository/organization.go:removeOrganizationRows": {
		"ansible_credentials": "Physical removal collects all credential references before the cascade.",
		"projects":            "Physical removal collects all job credential references before the cascade.",
	},
	"core/repository/project.go:lockProjectPlaybooks": {
		"ansible_playbooks": "Physical removal locks every playbook before the cascade.",
	},
	"core/repository/registry_storage.go:Usage": {
		"modules":   "Retained module archives count toward their organization's storage usage.",
		"providers": "Retained provider files count toward their organization's storage usage.",
	},
	"core/repository/run.go:ListForDispatch": {
		"workspaces": "The read only orders runs that wait, and a delete ends the waiting runs of its workspaces.",
		"work_items": "The read only orders runs that wait, and a delete cancels their waiting work items.",
	},
	"core/repository/run.go:runUnstartable": {
		"work_items":  "The condition judges a run that waits, and a delete cancels its waiting work items.",
		"agent_pools": "The condition judges a run that waits, and a delete ends the waiting runs of its workspaces.",
		"workspaces":  "The condition judges a run that waits, and a delete ends the waiting runs of its workspaces.",
		"projects":    "The condition judges a run that waits, and a delete ends the waiting runs of its workspaces.",
	},
	"core/repository/state_lock.go:AcquireLock": {
		"workspaces": "A lock must keep a run out of the state also while its workspace is kept after a delete.",
	},
	"core/repository/workspace.go:Unlock": {
		"agent_pools": "The pools of the runs that waited for the unlock only get a wakeup, which starts nothing by itself.",
	},
	"core/repository/workspace_lock.go:runWaitsForLock": {
		"workspaces": "A lock must hold a run back also while its workspace is kept after a delete.",
	},
	"core/repository/workspace_lock.go:WakeWaitingRuns": {
		"agent_pools": "The runs are read in the live scope, and their pools only get a wakeup.",
	},
	"core/repository/runner.go:ReleaseStaleWorkItemReservations": {
		"work_items": "Reconciliation releases stale reservations on physical rows.",
	},
	"core/repository/runner.go:activeWork": {
		"work_items": "Runner removal must account for all placements before deciding it is idle.",
	},
	"core/services/ansible/legacy_syncs.go:CancelLegacySyncs": {
		"ansible_inventories":       "Startup reconciles stored legacy sync status.",
		"ansible_inventory_sources": "Startup reconciles stored legacy sync status.",
	},
	"core/services/ansible/playbook_snapshot_cleanup.go:obsoleteSnapshots": {
		"ansible_playbooks": "Kept playbook references must protect their storage objects.",
		"work_items":        "Kept work item references must protect their storage objects.",
	},
	"core/services/ansible/playbook_snapshot_upgrade.go:InitializePlaybookSnapshotAssignments": {
		"ansible_playbooks": "Upgrade preserves snapshot assignments for stored job history.",
	},
	"backend/internal/services/auth/identity_audit.go:identityInventorySQL": {
		"projects":    "The audit event names the organization of every stored key, also of a kept project.",
		"agent_pools": "The audit event names the organization of every stored key, also of a kept pool.",
	},
	"backend/internal/services/schema/key_evidence.go:Organization": {
		"workspaces": "A stored value still needs its key under a kept workspace, so its organization is named too.",
		"projects":   "A stored value still needs its key under a kept project, so its organization is named too.",
	},
}

func TestTombstoneSQL(t *testing.T) {
	seen := make(map[*ast.CallExpr]bool)
	scanTombstoneSources(t, func(pos token.Position, function string, n ast.Node) bool {
		allowed := physicalTombstoneReads[filepath.ToSlash(pos.Filename)+":"+function]
		if call, ok := n.(*ast.CallExpr); ok {
			for _, table := range unscopedTombstoneSQL(tombstoneTableSQL(call, seen)) {
				if allowed[table] == "" {
					t.Errorf("%s (%s) reads %s with Table without a live scope", pos, function, table)
				}
			}
		}
		expr, ok := n.(ast.Expr)
		if !ok {
			return true
		}
		sql, ok := tombstoneSQLExpression(expr)
		if !ok {
			return true
		}
		for _, table := range unscopedTombstoneSQL(sql) {
			if allowed[table] != "" {
				continue
			}
			t.Errorf("%s (%s) reads %s without a live scope", pos, function, table)
		}
		return false
	})
}

// Check Table and its Where clauses together. The source walk visits the outer call
// first, so record the inner calls to check each chain only once.
func tombstoneTableSQL(call *ast.CallExpr, seen map[*ast.CallExpr]bool) string {
	var table string
	var predicates []string
	for call != nil && !seen[call] {
		seen[call] = true
		method, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			break
		}
		if len(call.Args) > 0 {
			switch method.Sel.Name {
			case "Table":
				table, _ = tombstoneSQLExpression(call.Args[0])
			case "Where":
				if sql, ok := tombstoneSQLExpression(call.Args[0]); ok {
					predicates = append(predicates, sql)
				}
			}
		}
		call, _ = method.X.(*ast.CallExpr)
	}
	if !tombstoneGORMTable.MatchString(table) {
		return ""
	}
	return "FROM " + table + " WHERE " + strings.Join(predicates, " AND ")
}

func liveScopeMarker(table, alias string) string {
	return "/* live " + table + " " + alias + " */"
}

// Resolve string concatenation so a SQL fragment can use a shared predicate.
// Bind parameters and unrelated Go expressions contribute no SQL.
func tombstoneSQLExpression(expr ast.Expr) (string, bool) {
	switch node := expr.(type) {
	case *ast.BasicLit:
		if node.Kind == token.STRING {
			sql, err := strconv.Unquote(node.Value)
			return sql, err == nil
		}
	case *ast.BinaryExpr:
		if node.Op == token.ADD {
			left, hasLeft := tombstoneSQLExpression(node.X)
			right, hasRight := tombstoneSQLExpression(node.Y)
			return left + right, hasLeft || hasRight
		}
	case *ast.CallExpr:
		var name string
		switch fn := node.Fun.(type) {
		case *ast.Ident:
			name = fn.Name
		case *ast.SelectorExpr:
			name = fn.Sel.Name
		}
		if (name == "liveScopePredicate" || name == "LiveScopeSQL") && len(node.Args) == 2 {
			table, hasTable := tombstoneSQLExpression(node.Args[0])
			alias, hasAlias := tombstoneSQLExpression(node.Args[1])
			if hasTable && hasAlias {
				return liveScopeMarker(table, alias), true
			}
		}
	}
	return "", false
}

func scanTombstoneSources(t *testing.T, visit func(token.Position, string, ast.Node) bool) {
	t.Helper()
	root := filepath.Clean("../../../../..")
	if _, err := fs.Stat(os.DirFS(root), "go.work"); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"core", "backend"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			relative, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			scan := func(node ast.Node, symbol string) {
				ast.Inspect(node, func(n ast.Node) bool {
					if n == nil {
						return true
					}
					pos := fset.Position(n.Pos())
					pos.Filename = relative
					return visit(pos, symbol, n)
				})
			}
			for _, decl := range file.Decls {
				switch decl := decl.(type) {
				case *ast.FuncDecl:
					scan(decl, decl.Name.Name)
				case *ast.GenDecl:
					for _, spec := range decl.Specs {
						if value, ok := spec.(*ast.ValueSpec); ok {
							scan(value, value.Names[0].Name)
						}
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
