/*
Licensed to the Apache Software Foundation (ASF) under one or more
contributor license agreements.  See the NOTICE file distributed with
this work for additional information regarding copyright ownership.
The ASF licenses this file to You under the Apache License, Version 2.0
(the "License"); you may not use this file except in compliance with
the License.  You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package jobsnapshot defines the all-pages boundary for GitHub Jobs fallback.
// A missing source is not an empty successful snapshot. Callers must publish only
// Complete results, and must retain their last complete snapshot otherwise.
package jobsnapshot

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/apache/incubator-devlake/core/models/common"
	githubModels "github.com/apache/incubator-devlake/plugins/github/models"
)

type Identity struct {
	Connection   uint64
	RepositoryID int64
	Repository   string
	Run          int64
	Attempt      int
	Suite        int64
	SuiteNode    string
}

type State string

const (
	Complete          State = "COMPLETE"
	SourceUnavailable State = "SOURCE_UNAVAILABLE"
)

type Snapshot struct {
	Identity   Identity
	State      State
	ObservedAt time.Time
	Jobs       []Job
	Run        json.RawMessage
	principal  string
	request    string
	generation uint64
}

// Fetch uses the same credential and endpoint as the owning collection task.
// Implementations must not follow redirects to another origin or log secrets.
type Fetch func(context.Context, string, url.Values) (int, []byte, error)

type Job struct {
	// Source is empty for REST (including snapshots written before this field).
	// GraphQL has no Actions job ID or per-job runAttempt; do not invent them.
	Source      string          `json:"source,omitempty"`
	NodeID      string          `json:"node_id,omitempty"`
	ID          int64           `json:"id"`
	RunID       int64           `json:"run_id"`
	RunAttempt  int             `json:"run_attempt"`
	CheckRunURL string          `json:"check_run_url"`
	Name        string          `json:"name"`
	Status      string          `json:"status"`
	Conclusion  string          `json:"conclusion"`
	StartedAt   *time.Time      `json:"started_at"`
	CompletedAt *time.Time      `json:"completed_at"`
	HTMLURL     string          `json:"html_url"`
	Steps       json.RawMessage `json:"steps"`
	// CheckRunID is the GraphQL databaseId. REST job.id is a different namespace.
	CheckRunID int64 `json:"check_run_id"`
}

type run struct {
	ID         int64  `json:"id"`
	Attempt    int    `json:"run_attempt"`
	Suite      int64  `json:"check_suite_id"`
	SuiteNode  string `json:"check_suite_node_id"`
	Repository struct {
		ID       int64  `json:"id"`
		FullName string `json:"full_name"`
	} `json:"repository"`
}

func (i Identity) valid() bool {
	parts := strings.Split(i.Repository, "/")
	return i.Connection > 0 && i.RepositoryID > 0 && i.Run > 0 && i.Attempt > 0 && i.Suite > 0 &&
		i.SuiteNode != "" && len(i.SuiteNode) <= 255 && len(i.Repository) <= 255 && len(parts) == 2 && safeName(parts[0]) && safeName(parts[1])
}
func safeName(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

// ResolveREST requires the precise run attempt, never the latest attempt endpoint.
// It validates the run before and after pagination. Any unknown/error response
// discards the candidate; a 404 records absence without claiming deletion.
func ResolveREST(ctx context.Context, identity Identity, endpoint string, fetch Fetch, now time.Time) (Snapshot, error) {
	return resolveREST(ctx, identity, endpoint, fetch, now, nil, nil)
}

// RESTProgress is a bounded candidate, never a published complete snapshot.
// The owner persists it together with the credential generation and scope lease.
// A save error prevents publication. Unknown failures invalidate the candidate;
// exhausted budget alone preserves it for a later request/window.
type RESTProgress struct {
	Identity Identity
	Endpoint string
	NextPage int
	Expected int
	Jobs     []Job
	RunHash  string
}

func ResolveRESTResumable(ctx context.Context, identity Identity, endpoint string, fetch Fetch, now time.Time,
	progress *RESTProgress, save func(RESTProgress) error) (Snapshot, error) {
	if progress == nil || save == nil {
		return Snapshot{}, fmt.Errorf("missing durable REST progress")
	}
	return resolveREST(ctx, identity, endpoint, fetch, now, progress, save)
}

func resolveREST(ctx context.Context, identity Identity, endpoint string, fetch Fetch, now time.Time,
	progress *RESTProgress, save func(RESTProgress) error) (Snapshot, error) {
	empty := Snapshot{Identity: identity, ObservedAt: now.UTC()}
	base, err := url.Parse(endpoint)
	if !identity.valid() || fetch == nil || now.IsZero() || err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return empty, fmt.Errorf("invalid GitHub Jobs collection identity")
	}
	// GitHub masks private-repository access loss as 404. Resolve the stable
	// repository ID first; a repository-level failure is never a run-level gap.
	readRepository := func() (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		status, body, err := fetch(ctx, "repositories/"+strconv.FormatInt(identity.RepositoryID, 10), nil)
		if err != nil {
			return "", err
		}
		if status != 200 {
			return "", fmt.Errorf("GitHub repository lookup HTTP %d", status)
		}
		var repository struct {
			ID       int64  `json:"id"`
			FullName string `json:"full_name"`
		}
		if err := json.Unmarshal(body, &repository); err != nil || repository.ID != identity.RepositoryID {
			return "", fmt.Errorf("GitHub repository identity unconfirmed")
		}
		candidate := identity
		candidate.Repository = repository.FullName
		if !candidate.valid() {
			return "", fmt.Errorf("invalid canonical GitHub repository name")
		}
		return repository.FullName, nil
	}
	canonical, err := readRepository()
	if err != nil {
		return empty, err
	}
	identity.Repository = canonical
	empty.Identity = identity
	confirmAbsence := func() error {
		current, err := readRepository()
		if err != nil {
			return err
		}
		if !strings.EqualFold(current, canonical) {
			return fmt.Errorf("GitHub repository renamed during collection")
		}
		// Repository metadata visibility does not imply Actions permission. GitHub
		// may mask an inaccessible run as 404; require a valid Actions list response
		// with the identical credential before recording a target-level gap.
		status, body, err := fetch(ctx, "repos/"+canonical+"/actions/runs", url.Values{"per_page": {"1"}, "page": {"1"}})
		if err != nil {
			return err
		}
		var access struct {
			Total *int               `json:"total_count"`
			Runs  *[]json.RawMessage `json:"workflow_runs"`
		}
		if status != 200 || json.Unmarshal(body, &access) != nil || access.Total == nil || *access.Total < 0 || access.Runs == nil {
			return fmt.Errorf("GitHub Actions access unconfirmed (HTTP %d)", status)
		}
		return nil
	}
	root := "repos/" + identity.Repository + "/actions/runs/" + strconv.FormatInt(identity.Run, 10) + "/attempts/" + strconv.Itoa(identity.Attempt)
	var verifiedRun json.RawMessage
	runHash := ""
	verify := func() (bool, error) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		status, body, err := fetch(ctx, root, nil)
		if err != nil {
			return false, err
		}
		if status == 404 {
			return false, confirmAbsence()
		}
		if status != 200 {
			return false, fmt.Errorf("GitHub run lookup HTTP %d", status)
		}
		var r run
		if err := json.Unmarshal(body, &r); err != nil {
			return false, fmt.Errorf("invalid GitHub run response")
		}
		if r.ID != identity.Run || r.Attempt != identity.Attempt || r.Suite != identity.Suite || r.SuiteNode != identity.SuiteNode || r.Repository.ID != identity.RepositoryID || !strings.EqualFold(r.Repository.FullName, identity.Repository) {
			return false, fmt.Errorf("GitHub run identity changed")
		}
		hash, err := runPublicationHash(body)
		if err != nil {
			return false, err
		}
		if runHash != "" && runHash != hash {
			return false, fmt.Errorf("GitHub run changed during Jobs collection")
		}
		runHash = hash
		verifiedRun = append(json.RawMessage(nil), body...)
		return true, nil
	}
	exists, err := verify()
	if err != nil {
		return empty, err
	}
	if !exists {
		empty.State = SourceUnavailable
		return empty, nil
	}
	jobs := make([]Job, 0)
	ids, checks := map[int64]bool{}, map[int64]bool{}
	expected, nextPage := -1, 1
	if progress != nil && progress.NextPage != 0 {
		if progress.Identity != identity || progress.Endpoint != endpoint || progress.RunHash != runHash || progress.NextPage < 2 || progress.NextPage > 10001 || progress.Expected < 0 || progress.Expected > 1000000 || progress.Jobs == nil || len(progress.Jobs) > progress.Expected {
			return empty, fmt.Errorf("REST progress identity or run changed")
		}
		nextPage, expected = progress.NextPage, progress.Expected
		jobs = append(jobs, progress.Jobs...)
		for _, job := range jobs {
			check, e := checkID(base, identity.Repository, job.CheckRunURL)
			if e != nil || check != job.CheckRunID || job.ID <= 0 || job.RunID != identity.Run || job.RunAttempt != identity.Attempt || ids[job.ID] || checks[check] {
				return empty, fmt.Errorf("invalid persisted REST jobs")
			}
			ids[job.ID], checks[check] = true, true
		}
	}
	finish := func() (Snapshot, error) {
		exists, err := verify()
		if err != nil {
			return empty, err
		}
		if !exists {
			empty.State = SourceUnavailable
			return empty, nil
		}
		return Snapshot{Identity: identity, State: Complete, ObservedAt: now.UTC(), Jobs: jobs, Run: verifiedRun}, nil
	}
	if expected >= 0 && len(jobs) == expected {
		return finish()
	}
	for page := nextPage; page <= 10000; page++ {
		if err := ctx.Err(); err != nil {
			return empty, err
		}
		status, body, err := fetch(ctx, root+"/jobs", url.Values{"page": {strconv.Itoa(page)}, "per_page": {"100"}})
		if err != nil {
			return empty, err
		}
		if status == 404 {
			if err := confirmAbsence(); err != nil {
				return empty, err
			}
			empty.State = SourceUnavailable
			return empty, nil
		}
		if status != 200 {
			return empty, fmt.Errorf("GitHub jobs lookup HTTP %d", status)
		}
		var response struct {
			Total *int   `json:"total_count"`
			Jobs  *[]Job `json:"jobs"`
		}
		if err := json.Unmarshal(body, &response); err != nil || response.Total == nil || response.Jobs == nil || *response.Total < 0 || *response.Total > 1000000 {
			return empty, fmt.Errorf("invalid GitHub jobs page")
		}
		if expected < 0 {
			expected = *response.Total
		}
		if *response.Total != expected || len(*response.Jobs) > 100 || len(jobs)+len(*response.Jobs) > expected {
			return empty, fmt.Errorf("GitHub jobs pagination changed")
		}
		for _, job := range *response.Jobs {
			check, err := checkID(base, identity.Repository, job.CheckRunURL)
			if err != nil || job.ID <= 0 || job.RunID != identity.Run || job.RunAttempt != identity.Attempt || ids[job.ID] || checks[check] {
				return empty, fmt.Errorf("GitHub job identity changed or duplicated")
			}
			ids[job.ID], checks[check] = true, true
			job.CheckRunID = check
			jobs = append(jobs, job)
		}
		if save != nil {
			candidate := RESTProgress{Identity: identity, Endpoint: endpoint, NextPage: page + 1, Expected: expected, Jobs: append([]Job{}, jobs...), RunHash: runHash}
			payload, e := json.Marshal(candidate)
			if e != nil || len(payload) > 16*1024*1024 {
				return empty, fmt.Errorf("REST candidate exceeds storage limit")
			}
			if err := save(candidate); err != nil {
				return empty, err
			}
			*progress = candidate
		}
		if len(jobs) == expected {
			return finish()
		}
		if len(*response.Jobs) == 0 {
			return empty, fmt.Errorf("GitHub jobs pagination did not advance")
		}
	}
	return empty, fmt.Errorf("GitHub jobs page limit exceeded")
}

func checkID(base *url.URL, repo, raw string) (int64, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != base.Scheme || !strings.EqualFold(u.Host, base.Host) || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" {
		return 0, fmt.Errorf("unexpected Check Run URL")
	}
	prefix := strings.TrimRight(base.Path, "/") + "/repos/" + repo + "/check-runs/"
	if len(u.Path) < len(prefix) || !strings.EqualFold(u.Path[:len(prefix)], prefix) {
		return 0, fmt.Errorf("Check Run repository changed")
	}
	rawID := u.Path[len(prefix):]
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || id <= 0 || strconv.FormatInt(id, 10) != rawID {
		return 0, fmt.Errorf("invalid Check Run ID")
	}
	return id, nil
}

// Compare the source fields actually persisted and converted, not the whole
// REST envelope. Repository stars/push metadata or JSON object key order can
// change independently of this workflow and must not restart a long Jobs scan.
// Repository identity is separately verified on each parent response above.
func runPublicationHash(body []byte) (string, error) {
	var run githubModels.GithubRun
	if json.Unmarshal(body, &run) != nil {
		return "", fmt.Errorf("invalid GitHub run response")
	}
	run.NoPKModel = common.NoPKModel{}
	run.ConnectionId, run.RepoId = 0, 0
	run.Type, run.Environment = "", "" // derived from the owning task's frozen configuration
	canonical, err := json.Marshal(run)
	if err != nil {
		return "", fmt.Errorf("invalid GitHub run publication fields")
	}
	return fmt.Sprintf("%x", sha256.Sum256(canonical)), nil
}
