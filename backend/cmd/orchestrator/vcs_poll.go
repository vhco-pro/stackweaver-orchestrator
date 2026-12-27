// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package main

import (
	"os"

	"github.com/michielvha/stackweaver/backend/internal/api/keyqueue"
	"github.com/michielvha/stackweaver/backend/internal/services/vcsdispatch"
	"github.com/michielvha/stackweaver/backend/internal/services/vcspoll"
	"github.com/michielvha/stackweaver/core/queue"
	"github.com/michielvha/stackweaver/core/repository"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/encryptionkey"
	"github.com/michielvha/stackweaver/core/services/variable"
	"github.com/michielvha/stackweaver/core/services/vcs"
	"github.com/michielvha/stackweaver/core/settings"
	"gorm.io/gorm"
)

// newVCSPoller builds the poller with everything a webhook delivery is dispatched with in the API.
func newVCSPoller(db *gorm.DB, q *queue.RedisQueue, providers *vcs.ProviderRegistry, githubStatus *vcs.GitHubStatusService, adoStatus *vcs.AzureDevOpsStatusService, s vcspoll.Settings) *vcspoll.Poller {
	jobs, templates := repository.NewAnsibleJobRepository(db), repository.NewAnsibleJobTemplateRepository(db)
	playbooks, inventories := repository.NewAnsiblePlaybookRepository(db), repository.NewAnsibleInventoryRepository(db)
	workspaces, items := repository.NewWorkspaceRepository(db), ansible.NewWorkItemService(db, q.Client())
	variables := variable.NewServiceWithTemplateVariables(
		repository.NewVariableRepository(db), repository.NewVariableSetRepository(db), workspaces,
		repository.NewAnsibleJobTemplateVariableRepository(db), encryptionkey.Resolve(encryptionkey.AnsibleKey(os.Getenv)),
	)
	launches := ansible.NewJobServiceWithVariables(jobs, playbooks, inventories, templates, repository.NewProjectRepository(db), variables, q)
	launches.SetAllowedRegistries(settings.AllowedRegistries(os.Getenv))
	launches.SetInventorySourceRepo(repository.NewAnsibleInventorySourceRepository(db))
	launches.SetWorkItems(items)

	return vcspoll.New(&vcsdispatch.Dispatcher{
		Connections: repository.NewVCSConnectionRepository(db), Workspaces: workspaces, Runs: repository.NewRunRepository(db),
		Inventories: inventories, Playbooks: playbooks, Events: repository.NewWebhookEventRepository(db),
		// The captures of one workspace, for which the poller's connections can meet, hold one database connection.
		Captures:  keyqueue.New("polled capture", keyqueue.Options{}),
		WorkItems: items, Polls: repository.NewVCSPollRepository(db), Templates: templates, Jobs: launches,
		Modules: repository.NewModuleRepository(db), ModuleVersions: repository.NewModuleVersionRepository(db),
		GitHubStatus: githubStatus, AzureDevOpsStatus: adoStatus, Providers: providers, TargetURL: buildTargetURL,
	}, repository.NewVCSConnectionHealthRepository(db), s)
}
