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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// RunListing describes only a fully enumerated creation-time range. It does not
// certify Jobs, conversions, or a metric's dependency lookback. Callers stage all
// emitted rows until this function returns successfully, then reconcile against
// the durable pre-list workset; missing rows alone never authorize deletion.
type RunListing struct {
	RepositoryID int64
	Repository   string
	From         time.Time
	Until        time.Time
	Count        int64
	Digest       string
}

type listedRun struct {
	run
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Status    string    `json:"status"`
}

// ListRunCandidates enumerates a fixed half-open creation-time range. Unlike the
// legacy finalizable helper, it does not treat completed workflow runs as
// immutable, or use the number of completed rows as a pagination boundary.
//
// GitHub caps filtered Actions run searches at 1000 results. Split dense windows
// before consuming them, down to one-second API precision; if even that window
// reaches the cap, fail explicitly instead of claiming complete coverage. New
// runs created after Until cannot shift later pages in this fixed range. A count
// change or duplicate within a window invalidates the enumeration.
//
// fetch is the owning principal's normal rate-limited REST path, NOT the missing
// target reprobe budget. emit must durably stage a page without publishing it.
func ListRunCandidates(ctx context.Context, repositoryID int64, from, until time.Time, fetch Fetch,
	emit func([]json.RawMessage) error,
) (RunListing, error) {
	var empty RunListing
	if ctx == nil || repositoryID <= 0 || from.IsZero() || until.IsZero() || fetch == nil || emit == nil {
		return empty, fmt.Errorf("invalid GitHub run listing")
	}
	// GitHub timestamps have second precision. Ceil the inclusive lower bound
	// and ceil the exclusive upper bound to preserve the caller's interval.
	ceilSecond := func(t time.Time) time.Time {
		floor := t.UTC().Truncate(time.Second)
		if floor.Before(t) {
			return floor.Add(time.Second)
		}
		return floor
	}
	from, until = ceilSecond(from), ceilSecond(until)
	if !from.Before(until) || from.Before(time.Unix(0, 0)) || until.After(time.Now().UTC().Truncate(time.Second)) {
		return empty, fmt.Errorf("GitHub run listing requires a fixed past range")
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	status, body, err := fetch(ctx, "repositories/"+strconv.FormatInt(repositoryID, 10), nil)
	if err != nil {
		return empty, err
	}
	var repo struct {
		ID       int64  `json:"id"`
		FullName string `json:"full_name"`
	}
	if status != 200 || json.Unmarshal(body, &repo) != nil || repo.ID != repositoryID {
		return empty, fmt.Errorf("GitHub run listing repository unconfirmed")
	}
	parts := strings.Split(repo.FullName, "/")
	if len(parts) != 2 || !safeName(parts[0]) || !safeName(parts[1]) {
		return empty, fmt.Errorf("invalid GitHub run listing repository")
	}
	root := "repos/" + repo.FullName + "/actions/runs"
	result := RunListing{RepositoryID: repositoryID, Repository: repo.FullName, From: from, Until: until}
	digest := sha256.New()
	type page struct {
		Total *int               `json:"total_count"`
		Runs  *[]json.RawMessage `json:"workflow_runs"`
	}
	read := func(start, end time.Time, number int) (page, error) {
		var p page
		if err := ctx.Err(); err != nil {
			return p, err
		}
		query := url.Values{"per_page": {"30"}, "page": {strconv.Itoa(number)}, "created": {start.Format(time.RFC3339) + ".." + end.Add(-time.Second).Format(time.RFC3339)}}
		status, body, err := fetch(ctx, root, query)
		if err != nil {
			return p, err
		}
		if status != 200 || json.Unmarshal(body, &p) != nil || p.Total == nil || *p.Total < 0 || p.Runs == nil || len(*p.Runs) > 30 {
			return p, fmt.Errorf("invalid GitHub run listing page (HTTP %d)", status)
		}
		return p, nil
	}
	// Only keep witnesses from active partition ancestors (at most 30 per level).
	witnesses := map[int64]bool{}
	var visit func(time.Time, time.Time, int) error
	visit = func(start, end time.Time, depth int) error {
		if depth > 48 {
			return fmt.Errorf("GitHub run listing partition limit exceeded")
		}
		first, err := read(start, end, 1)
		if err != nil {
			return err
		}
		if *first.Total >= 1000 {
			seconds := int64(end.Sub(start) / time.Second)
			if seconds <= 1 {
				return fmt.Errorf("GitHub run listing exceeds API cap within one second")
			}
			// GitHub may saturate total_count itself. It is a lower bound,
			// not an exact sum for child windows. Retain the IDs actually seen
			// here so their disappearance cannot be hidden by that saturation.
			partitionIDs := make([]int64, 0, len(*first.Runs))
			for _, raw := range *first.Runs {
				var candidate listedRun
				if json.Unmarshal(raw, &candidate) != nil || candidate.ID <= 0 || candidate.Repository.ID != repositoryID ||
					candidate.CreatedAt.Before(start) || !candidate.CreatedAt.Before(end) {
					return fmt.Errorf("invalid GitHub partition witness")
				}
				if _, exists := witnesses[candidate.ID]; !exists {
					witnesses[candidate.ID] = false
					partitionIDs = append(partitionIDs, candidate.ID)
				}
			}
			middle := start.Add(time.Duration(seconds/2) * time.Second)
			// Newest windows first, matching the legacy run-list ordering.
			before := result.Count
			if err := visit(middle, end, depth+1); err != nil {
				return err
			}
			if err := visit(start, middle, depth+1); err != nil {
				return err
			}
			if result.Count-before < int64(*first.Total) {
				return fmt.Errorf("GitHub run listing changed while partitioning")
			}
			for _, id := range partitionIDs {
				if !witnesses[id] {
					return fmt.Errorf("GitHub run disappeared while partitioning")
				}
				delete(witnesses, id)
			}
			return nil
		}
		total := *first.Total
		seen := map[int64]bool{}
		current := first
		for number := 1; ; number++ {
			if *current.Total != total || len(seen)+len(*current.Runs) > total {
				return fmt.Errorf("GitHub run listing changed while paging")
			}
			for _, raw := range *current.Runs {
				var candidate listedRun
				if json.Unmarshal(raw, &candidate) != nil || candidate.ID <= 0 || candidate.Attempt <= 0 || candidate.Repository.ID != repositoryID ||
					!strings.EqualFold(candidate.Repository.FullName, repo.FullName) || candidate.CreatedAt.Before(start) || !candidate.CreatedAt.Before(end) ||
					candidate.CreatedAt.IsZero() || candidate.CreatedAt.Nanosecond() != 0 || candidate.UpdatedAt.IsZero() || candidate.Status == "" || seen[candidate.ID] {
					return fmt.Errorf("GitHub listed run identity, date or uniqueness unconfirmed")
				}
				// An unfinished run still counts toward pagination. The collection
				// driver decides how it affects the previous completed generation.
				if candidate.Status == "completed" && (candidate.Suite <= 0 || candidate.SuiteNode == "") {
					return fmt.Errorf("completed GitHub run has no Check Suite identity")
				}
				seen[candidate.ID] = true
				if _, witnessed := witnesses[candidate.ID]; witnessed {
					witnesses[candidate.ID] = true
				}
				key, _ := json.Marshal(candidate)
				_, _ = digest.Write(key)
				_, _ = digest.Write([]byte{'\n'})
			}
			if len(*current.Runs) > 0 {
				if err := emit(*current.Runs); err != nil {
					return err
				}
			}
			if len(seen) == total {
				result.Count += int64(total)
				return nil
			}
			if len(*current.Runs) != 30 {
				return fmt.Errorf("GitHub run listing ended before its total (repository=%d from=%s until=%s page=%d expected=%d seen=%d returned=%d)",
					repositoryID, start.Format(time.RFC3339), end.Format(time.RFC3339), number, total, len(seen), len(*current.Runs))
			}
			current, err = read(start, end, number+1)
			if err != nil {
				return err
			}
		}
	}
	if err := visit(from, until, 0); err != nil {
		return empty, err
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	result.Digest = hex.EncodeToString(digest.Sum(nil))
	return result, nil
}
