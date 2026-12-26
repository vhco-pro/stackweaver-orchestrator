// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package ansible

import (
	"fmt"
	"testing"

	"github.com/michielvha/stackweaver/core/models"
)

// check-mode says that a job was launched as a dry run, whichever way it was: a playbook through its
// job type, an ad hoc command through its flag (#1400, AC-06).
func TestFormatJobResponse_CheckMode(t *testing.T) {
	for _, c := range []struct {
		jobType models.AnsibleJobType
		flag    bool
		want    bool
	}{
		{models.AnsibleJobTypeCheck, false, true},
		{models.AnsibleJobTypeRun, false, false},
		{models.AnsibleJobTypeSyntax, false, false},
		{models.AnsibleJobTypeAdHoc, false, false},
		{models.AnsibleJobTypeAdHoc, true, true},
		// The flag means nothing on a playbook job, which no launch sets it on.
		{models.AnsibleJobTypeRun, true, false},
		{models.AnsibleJobTypeSyntax, true, false},
	} {
		t.Run(fmt.Sprintf("%s with the flag %t", c.jobType, c.flag), func(t *testing.T) {
			job := &models.AnsibleJob{JobType: c.jobType, CheckMode: c.flag}
			if got := formatJobResponse(job, variableSetReads{}, "").Attributes.CheckMode; got != c.want {
				t.Errorf("check-mode = %t, want %t", got, c.want)
			}
		})
	}
}
