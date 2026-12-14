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

package jobsnapshot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

var fixture = Identity{Connection: 52, RepositoryID: 100, Repository: "owner/repo", Run: 11, Attempt: 2, Suite: 22, SuiteNode: "suite22"}
var observed = time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)

func runBody() []byte {
	return []byte(`{"id":11,"run_attempt":2,"check_suite_id":22,"check_suite_node_id":"suite22","repository":{"id":100,"full_name":"owner/repo"}}`)
}
func job(id int64) Job {
	return Job{ID: id, RunID: 11, RunAttempt: 2, CheckRunURL: fmt.Sprintf("https://api.github.com/repos/owner/repo/check-runs/%d", id+1000)}
}
func page(total int, jobs []Job) []byte {
	b, _ := json.Marshal(map[string]any{"total_count": total, "jobs": jobs})
	return b
}

func TestCompleteSnapshotRequiresEveryPageAndStableAttempt(t *testing.T) {
	calls := 0
	fetch := func(ctx context.Context, path string, query url.Values) (int, []byte, error) {
		calls++
		root := "repos/owner/repo/actions/runs/11/attempts/2"
		if path == root {
			return 200, runBody(), nil
		}
		if path != root+"/jobs" || query.Get("per_page") != "100" {
			t.Fatalf("wrong request %s %v", path, query)
		}
		if query.Get("page") == "1" {
			jobs := make([]Job, 100)
			for i := range jobs {
				jobs[i] = job(int64(i + 1))
			}
			return 200, page(101, jobs), nil
		}
		if query.Get("page") != "2" {
			t.Fatal("unexpected pagination")
		}
		return 200, page(101, []Job{job(101)}), nil
	}
	got, err := ResolveREST(context.Background(), fixture, "https://api.github.com/", withRepository(fetch), observed)
	if err != nil || got.State != Complete || len(got.Jobs) != 101 || calls != 4 {
		t.Fatalf("incomplete snapshot %+v %v calls=%d", got, err, calls)
	}
	if got.Jobs[0].CheckRunID != 1001 || got.Jobs[0].ID != 1 {
		t.Fatal("REST Job ID was confused with Check Run ID")
	}
}

func TestMissingOnAnyPageNeverPublishesPartialJobs(t *testing.T) {
	for _, missingCall := range []int{1, 2, 3, 4} {
		t.Run(fmt.Sprint(missingCall), func(t *testing.T) {
			calls := 0
			fetch := func(ctx context.Context, path string, q url.Values) (int, []byte, error) {
				calls++
				if calls == missingCall {
					return 404, nil, nil
				}
				if q == nil {
					return 200, runBody(), nil
				}
				if q.Get("page") == "1" {
					return 200, page(2, []Job{job(1)}), nil
				}
				return 200, page(2, []Job{job(2)}), nil
			}
			got, err := ResolveREST(context.Background(), fixture, "https://api.github.com/", withRepository(fetch), observed)
			if err != nil || got.State != SourceUnavailable || got.Jobs != nil {
				t.Fatalf("missing source became a snapshot: %+v %v", got, err)
			}
		})
	}
}

func TestUnknownFailuresAreNotAbsence(t *testing.T) {
	for _, status := range []int{301, 401, 403, 429, 500, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			fetch := func(context.Context, string, url.Values) (int, []byte, error) { return status, nil, nil }
			got, err := ResolveREST(context.Background(), fixture, "https://api.github.com/", withRepository(fetch), observed)
			if err == nil || got.State != "" || got.Jobs != nil {
				t.Fatalf("HTTP %d was tolerated", status)
			}
		})
	}
	fetch := func(context.Context, string, url.Values) (int, []byte, error) {
		return 0, nil, errors.New("transport unavailable")
	}
	if _, err := ResolveREST(context.Background(), fixture, "https://api.github.com/", withRepository(fetch), observed); err == nil {
		t.Fatal("transport failure ignored")
	}
}

func TestRejectsWrongRunAttemptRepositoryAndDuplicateCheck(t *testing.T) {
	cases := map[string][]Job{
		"wrong run": {job(1)}, "wrong attempt": {job(1)}, "wrong repo": {job(1)},
		"different host": {job(1)}, "duplicate job": {job(1), job(1)}, "duplicate check": {job(1), job(2)},
	}
	cases["wrong run"][0].RunID = 12
	cases["wrong attempt"][0].RunAttempt = 1
	cases["wrong repo"][0].CheckRunURL = "https://api.github.com/repos/other/repo/check-runs/1001"
	cases["different host"][0].CheckRunURL = "https://attacker.example/repos/owner/repo/check-runs/1001"
	cases["duplicate check"][1].CheckRunURL = cases["duplicate check"][0].CheckRunURL
	for name, jobs := range cases {
		t.Run(name, func(t *testing.T) {
			fetch := func(ctx context.Context, path string, q url.Values) (int, []byte, error) {
				if q == nil {
					return 200, runBody(), nil
				}
				return 200, page(len(jobs), jobs), nil
			}
			got, err := ResolveREST(context.Background(), fixture, "https://api.github.com/", withRepository(fetch), observed)
			if err == nil || got.Jobs != nil {
				t.Fatalf("invalid snapshot accepted: %+v %v", got, err)
			}
		})
	}
}

func TestChangingTotalsEmptyPagesAndMissingFieldsFailClosed(t *testing.T) {
	for _, body := range [][]byte{[]byte(`{}`), []byte(`{"total_count":0}`), []byte(`{"jobs":[]}`), page(3, []Job{}), page(3, []Job{job(2)})} {
		calls := 0
		fetch := func(ctx context.Context, path string, q url.Values) (int, []byte, error) {
			if q == nil {
				return 200, runBody(), nil
			}
			calls++
			if calls == 1 {
				return 200, page(2, []Job{job(1)}), nil
			}
			return 200, body, nil
		}
		got, err := ResolveREST(context.Background(), fixture, "https://api.github.com/", withRepository(fetch), observed)
		if err == nil || got.Jobs != nil {
			t.Fatalf("invalid page accepted: %+v %v", got, err)
		}
	}
}

func TestSuccessfulEmptyRunAndReappearanceAreDistinctFromAbsence(t *testing.T) {
	available := false
	fetch := func(ctx context.Context, path string, q url.Values) (int, []byte, error) {
		if !available {
			return 404, nil, nil
		}
		if q == nil {
			return 200, runBody(), nil
		}
		return 200, page(0, []Job{}), nil
	}
	missing, err := ResolveREST(context.Background(), fixture, "https://api.github.com/", withRepository(fetch), observed)
	if err != nil || missing.State != SourceUnavailable || missing.Jobs != nil {
		t.Fatal("missing state lost")
	}
	available = true
	recovered, err := ResolveREST(context.Background(), fixture, "https://api.github.com/", withRepository(fetch), observed.Add(time.Hour))
	if err != nil || recovered.State != Complete || recovered.Jobs == nil || len(recovered.Jobs) != 0 {
		t.Fatalf("reappearance blocked: %+v %v", recovered, err)
	}
}

func TestCancelledCollectionNeverQueriesOrPublishes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	fetch := func(context.Context, string, url.Values) (int, []byte, error) {
		t.Fatal("query after cancellation")
		return 0, nil, nil
	}
	got, err := ResolveREST(ctx, fixture, "https://api.github.com/", withRepository(fetch), observed)
	if !errors.Is(err, context.Canceled) || got.Jobs != nil || got.State != "" {
		t.Fatalf("cancel ignored: %+v %v", got, err)
	}
}

// Existing run/page tests assume that the repository itself remains readable.
func withRepository(fetch Fetch) Fetch {
	return func(ctx context.Context, path string, q url.Values) (int, []byte, error) {
		if path == "repos/owner/repo/actions/runs" {
			return 200, []byte(`{"total_count":0,"workflow_runs":[]}`), nil
		}
		if path == "repositories/100" {
			return 200, []byte(`{"id":100,"full_name":"owner/repo"}`), nil
		}
		return fetch(ctx, path, q)
	}
}

func TestRepositoryAccessLossIsNotRunAbsence(t *testing.T) {
	for _, status := range []int{301, 401, 403, 404, 429, 500} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			fetch := func(ctx context.Context, path string, q url.Values) (int, []byte, error) {
				if path != "repositories/100" {
					t.Fatal("run queried without repository access")
				}
				return status, nil, nil
			}
			got, err := ResolveREST(context.Background(), fixture, "https://api.github.com/", fetch, observed)
			if err == nil || got.State != "" || got.Jobs != nil {
				t.Fatalf("repository failure became absence: %+v %v", got, err)
			}
		})
	}
	for _, body := range []string{`{"id":101,"full_name":"owner/repo"}`, `{"id":100}`, `{"id":100,"full_name":"../repo"}`} {
		fetch := func(context.Context, string, url.Values) (int, []byte, error) { return 200, []byte(body), nil }
		if _, err := ResolveREST(context.Background(), fixture, "https://api.github.com/", fetch, observed); err == nil {
			t.Fatal("invalid repository accepted")
		}
	}
}

func TestRepositoryRenameAndCaseChangeUseVerifiedNumericIdentity(t *testing.T) {
	for _, canonical := range []string{"owner/renamed", "new-owner/new-repo", "OWNER/REPO"} {
		t.Run(canonical, func(t *testing.T) {
			fetch := func(ctx context.Context, path string, q url.Values) (int, []byte, error) {
				if path == "repositories/100" {
					return 200, []byte(fmt.Sprintf(`{"id":100,"full_name":%q}`, canonical)), nil
				}
				root := "repos/" + canonical + "/actions/runs/11/attempts/2"
				if path == root {
					return 200, []byte(strings.ReplaceAll(string(runBody()), "owner/repo", canonical)), nil
				}
				if path != root+"/jobs" {
					t.Fatalf("old repository route used: %s", path)
				}
				j := job(1)
				j.CheckRunURL = "https://api.github.com/repos/" + strings.ToLower(canonical) + "/check-runs/1001"
				return 200, page(1, []Job{j}), nil
			}
			got, err := ResolveREST(context.Background(), fixture, "https://api.github.com/", fetch, observed)
			if err != nil || got.State != Complete || got.Identity.Repository != canonical {
				t.Fatalf("rename failed: %+v %v", got, err)
			}
		})
	}
}

func TestAccessLostAfterInitialRepositoryProbeFailsClosed(t *testing.T) {
	probes := 0
	fetch := func(ctx context.Context, path string, q url.Values) (int, []byte, error) {
		if path == "repositories/100" {
			probes++
			if probes == 1 {
				return 200, []byte(`{"id":100,"full_name":"owner/repo"}`), nil
			}
			return 404, nil, nil
		}
		if q == nil {
			return 200, runBody(), nil
		}
		return 404, nil, nil
	}
	got, err := ResolveREST(context.Background(), fixture, "https://api.github.com/", fetch, observed)
	if err == nil || probes != 2 || got.State != "" || got.Jobs != nil {
		t.Fatalf("access loss during pagination masked: %+v %v", got, err)
	}
}

func TestRepositoryVisibilityAloneDoesNotProveActionsAccess(t *testing.T) {
	for _, status := range []int{401, 403, 404, 429, 500} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			fetch := func(ctx context.Context, path string, q url.Values) (int, []byte, error) {
				if path == "repositories/100" {
					return 200, []byte(`{"id":100,"full_name":"owner/repo"}`), nil
				}
				if path == "repos/owner/repo/actions/runs" {
					return status, nil, nil
				}
				return 404, nil, nil
			}
			got, err := ResolveREST(context.Background(), fixture, "https://api.github.com/", fetch, observed)
			if err == nil || got.State != "" || got.Jobs != nil {
				t.Fatalf("masked access became absence: %+v %v", got, err)
			}
		})
	}
}

func TestResumableRESTKeepsPagesWhenBudgetEnds(t *testing.T) {
	exhausted := errors.New("probe budget exhausted")
	progress := RESTProgress{}
	saved := RESTProgress{}
	blocked := true
	pages := []string{}
	fetch := withRepository(func(ctx context.Context, path string, q url.Values) (int, []byte, error) {
		if q == nil {
			return 200, runBody(), nil
		}
		if blocked && q.Get("page") == "2" {
			return 0, nil, exhausted
		}
		pages = append(pages, q.Get("page"))
		if q.Get("page") == "1" {
			return 200, page(2, []Job{job(1)}), nil
		}
		return 200, page(2, []Job{job(2)}), nil
	})
	persist := func(p RESTProgress) error {
		// Round-trip persisted bytes to model a fresh process, not shared memory.
		raw, err := json.Marshal(p)
		if err != nil {
			return err
		}
		return json.Unmarshal(raw, &saved)
	}
	got, err := ResolveRESTResumable(context.Background(), fixture, "https://api.github.com/", fetch, observed, &progress, persist)
	if !errors.Is(err, exhausted) || got.State != "" || got.Jobs != nil || saved.NextPage != 2 {
		t.Fatalf("bad paused result: %+v %+v %v", got, saved, err)
	}
	blocked = false
	got, err = ResolveRESTResumable(context.Background(), fixture, "https://api.github.com/", fetch, observed.Add(time.Hour), &saved, persist)
	if err != nil || got.State != Complete || len(got.Jobs) != 2 || len(got.Run) == 0 {
		t.Fatalf("resume failed: %+v %v", got, err)
	}
	if strings.Join(pages, ",") != "1,2" {
		t.Fatalf("repeated prior pages: %v", pages)
	}
}

func TestResumableRESTRejectsChangedRunAndFailedProgressSave(t *testing.T) {
	progress := RESTProgress{}
	fetch := withRepository(func(ctx context.Context, path string, q url.Values) (int, []byte, error) {
		if q == nil {
			return 200, runBody(), nil
		}
		return 200, page(1, []Job{job(1)}), nil
	})
	got, err := ResolveRESTResumable(context.Background(), fixture, "https://api.github.com/", fetch, observed, &progress, func(RESTProgress) error { return errors.New("database unavailable") })
	if err == nil || got.State != "" || got.Jobs != nil || progress.NextPage != 0 {
		t.Fatal("publication without durable candidate", got, err)
	}
	got, err = ResolveRESTResumable(context.Background(), fixture, "https://api.github.com/", fetch, observed, &progress, func(RESTProgress) error { return nil })
	if err != nil || got.State != Complete {
		t.Fatal(got, err)
	}
	changed := withRepository(func(ctx context.Context, path string, q url.Values) (int, []byte, error) {
		if q == nil {
			return 200, []byte(strings.Replace(string(runBody()), `"id":11`, `"status":"changed","id":11`, 1)), nil
		}
		t.Fatal("queried jobs after run changed")
		return 0, nil, nil
	})
	got, err = ResolveRESTResumable(context.Background(), fixture, "https://api.github.com/", changed, observed.Add(time.Hour), &progress, func(RESTProgress) error { return nil })
	if err == nil || got.State != "" || got.Jobs != nil {
		t.Fatal("changed run reused old pages", got, err)
	}
}

func TestRunPublicationHashIgnoresEnvelopeMetadataButNotPublishedFields(t *testing.T) {
	base := `{"id":11,"run_attempt":2,"check_suite_id":22,"check_suite_node_id":"suite22","status":"completed","head_sha":"abc","updated_at":"2026-12-14T00:00:00Z","repository":{"id":100,"full_name":"owner/repo","stargazers_count":1}}`
	var envelope map[string]interface{}
	if err := json.Unmarshal([]byte(base), &envelope); err != nil {
		t.Fatal(err)
	}
	envelope["repository"].(map[string]interface{})["stargazers_count"] = 2
	envelope["repository"].(map[string]interface{})["pushed_at"] = "2026-12-15T00:00:00Z"
	reordered, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	original, err := runPublicationHash([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	same, err := runPublicationHash(reordered)
	if err != nil || same != original {
		t.Fatalf("unrelated repository metadata invalidated run: %v", err)
	}
	for _, field := range []string{"head_sha", "status", "display_title", "updated_at"} {
		var changed map[string]interface{}
		if err := json.Unmarshal([]byte(base), &changed); err != nil {
			t.Fatal(err)
		}
		changed[field] = "changed"
		if field == "updated_at" {
			changed[field] = "2026-12-15T00:00:00Z"
		}
		body, err := json.Marshal(changed)
		if err != nil {
			t.Fatal(err)
		}
		hash, err := runPublicationHash(body)
		if err != nil || hash == original {
			t.Fatalf("published field %s change ignored: %v", field, err)
		}
	}
}
