// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package handlers

import (
	"errors"
	"slices"

	"github.com/michielvha/stackweaver/core/models"
	"github.com/michielvha/stackweaver/core/runnercontract"
	"github.com/michielvha/stackweaver/core/services/ansible"
	"github.com/michielvha/stackweaver/core/services/ansible/jobnames"
)

func isCustom(credential models.AnsibleCredential) bool {
	return credential.Type == models.CredentialTypeCustom
}

// setsVariable reports whether a custom credential of the set gives the job the environment variable.
func setsVariable(credentials []models.AnsibleCredential, name string) bool {
	return slices.ContainsFunc(credentials, func(credential models.AnsibleCredential) bool {
		if !isCustom(credential) {
			return false
		}
		variables, err := jobnames.OfCredential(&credential)
		return err == nil && slices.Contains(variables.Environment, name)
	})
}

// customCredentials opens the custom credentials of a job's set (#991, D5). It first refuses a variable
// that one of them and another credential or the platform both set, so that no order decides which value the
// job gets. env holds the job's variables with its per-run identities, builtIn those of its built-in
// credentials alone, and bound the cloud of its identity binding. An error is why the job cannot run, and
// holds no value.
func customCredentials(credentials []models.AnsibleCredential, env, builtIn map[string]string, bound string, decrypt func(string) (string, error)) ([]runnercontract.CustomCredential, error) {
	if !slices.ContainsFunc(credentials, isCustom) {
		return nil, nil
	}
	given := map[string]bool{}
	for name := range env {
		if _, own := builtIn[name]; !own {
			given[name] = true
		}
	}
	// The executor and the binding's pod add the variables that go with an identity.
	for cloud, names := range jobnames.Identity {
		if cloud != bound && !slices.ContainsFunc(names, func(name string) bool { return given[name] }) {
			continue
		}
		for _, name := range names {
			given[name] = true
		}
	}
	for i := range credentials {
		if err := jobnames.CheckCredential(credentials[:i], &credentials[i], given); err != nil {
			return nil, err
		}
	}
	var opened []runnercontract.CustomCredential
	for i := range credentials {
		if !isCustom(credentials[i]) {
			continue
		}
		credential, err := ansible.OpenCustomCredential(&credentials[i], decrypt)
		if err != nil {
			return nil, err
		}
		opened = append(opened, credential)
	}
	return opened, nil
}

// openSecret decrypts one stored secret.
func (h *RunnerAgentHandler) openSecret(sealed string) (string, error) {
	if h.cryptoService == nil {
		return "", errors.New("no encryption key is configured")
	}
	return h.cryptoService.Decrypt(sealed)
}
