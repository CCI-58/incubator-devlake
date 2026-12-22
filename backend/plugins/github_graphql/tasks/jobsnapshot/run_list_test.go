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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var listingStart = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

func listingRow(t *testing.T, id int, created time.Time, status string) json.RawMessage {
	t.Helper()
	body, err := json.Marshal(map[string]interface{}{"id": id, "run_attempt": 2, "check_suite_id": id + 1000, "check_suite_node_id": fmt.Sprintf("suite%d", id), "status": status, "created_at": created, "updated_at": created, "repository": map[string]interface{}{"id": 100, "full_name": "owner/repo"}})
	require.NoError(t, err)
	return body
}
func listingPage(t *testing.T, total int, rows []json.RawMessage) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]interface{}{"total_count": total, "workflow_runs": rows})
	require.NoError(t, err)
	return body
}
func listingFetch(t *testing.T, fetch Fetch) Fetch {
	t.Helper()
	return func(ctx context.Context, path string, q url.Values) (int, []byte, error) {
		if path == "repositories/100" {
			return 200, []byte(`{"id":100,"full_name":"owner/repo"}`), nil
		}
		require.Equal(t, "repos/owner/repo/actions/runs", path)
		require.Equal(t, "30", q.Get("per_page"))
		require.Empty(t, q.Get("status"), "unfinished runs count toward actual API pagination")
		return fetch(ctx, path, q)
	}
}

func TestRunListingDoesNotStopAtAnUnfinishedFirstPage(t *testing.T) {
	calls, emitted := 0, 0
	fetch := listingFetch(t, func(ctx context.Context, path string, q url.Values) (int, []byte, error) {
		calls++
		rows := []json.RawMessage{}
		if q.Get("page") == "1" {
			for i := 1; i <= 30; i++ {
				rows = append(rows, listingRow(t, i, listingStart, "in_progress"))
			}
		} else {
			rows = append(rows, listingRow(t, 31, listingStart, "completed"))
		}
		return 200, listingPage(t, 31, rows), nil
	})
	got, err := ListRunCandidates(context.Background(), 100, listingStart, listingStart.Add(time.Second), fetch, func(rows []json.RawMessage) error { emitted += len(rows); return nil })
	require.NoError(t, err)
	require.Equal(t, 2, calls)
	require.Equal(t, 31, emitted)
	require.EqualValues(t, 31, got.Count)
	require.Len(t, got.Digest, 64)
}

func TestRunListingSplitsSearchCapWithoutLosingBoundarySecond(t *testing.T) {
	for _, capped := range []bool{false, true} {
		t.Run(fmt.Sprintf("capped=%v", capped), func(t *testing.T) {
			testRunListingPartition(t, capped)
		})
	}
}

func testRunListingPartition(t *testing.T, capped bool) {
	calls, emitted := 0, 0
	fetch := listingFetch(t, func(ctx context.Context, path string, q url.Values) (int, []byte, error) {
		calls++
		bounds := strings.Split(q.Get("created"), "..")
		start, err := time.Parse(time.RFC3339, bounds[0])
		require.NoError(t, err)
		end, err := time.Parse(time.RFC3339, bounds[1])
		require.NoError(t, err)
		all := []json.RawMessage{}
		for i := 1500; i >= 1; i-- {
			created := listingStart
			if i > 750 {
				created = created.Add(time.Second)
			}
			if !created.Before(start) && !created.After(end) {
				all = append(all, listingRow(t, i, created, "completed"))
			}
		}
		page, err := strconv.Atoi(q.Get("page"))
		require.NoError(t, err)
		lo, hi := (page-1)*30, page*30
		if hi > len(all) {
			hi = len(all)
		}
		total := len(all)
		if capped && total > 1000 {
			total = 1000
		}
		return 200, listingPage(t, total, all[lo:hi]), nil
	})
	seen := map[int64]bool{}
	got, err := ListRunCandidates(context.Background(), 100, listingStart, listingStart.Add(2*time.Second), fetch, func(rows []json.RawMessage) error {
		for _, raw := range rows {
			var row listedRun
			require.NoError(t, json.Unmarshal(raw, &row))
			require.False(t, seen[row.ID])
			seen[row.ID] = true
		}
		emitted += len(rows)
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, 1500, emitted)
	require.EqualValues(t, 1500, got.Count)
	require.Equal(t, 51, calls, "one cap probe plus both fully paginated one-second windows")
}

func TestRunListingRejectsCountChangesDuplicatesAndIncompletePages(t *testing.T) {
	for _, scenario := range []string{"count", "duplicate", "short"} {
		t.Run(scenario, func(t *testing.T) {
			fetch := listingFetch(t, func(ctx context.Context, path string, q url.Values) (int, []byte, error) {
				rows := []json.RawMessage{}
				total := 31
				if q.Get("page") == "1" {
					for i := 1; i <= 30; i++ {
						rows = append(rows, listingRow(t, i, listingStart, "completed"))
					}
				} else {
					id := 31
					if scenario == "duplicate" {
						id = 1
					}
					if scenario == "count" {
						total = 30
					}
					if scenario != "short" {
						rows = append(rows, listingRow(t, id, listingStart, "completed"))
					}
				}
				return 200, listingPage(t, total, rows), nil
			})
			got, err := ListRunCandidates(context.Background(), 100, listingStart, listingStart.Add(time.Second), fetch, func([]json.RawMessage) error { return nil })
			require.Error(t, err)
			if scenario == "short" {
				require.EqualError(t, err, "GitHub run listing ended before its total (repository=100 from=2020-01-01T00:00:00Z until=2020-01-01T00:00:01Z page=2 expected=31 seen=30 returned=0)")
			}
			require.Empty(t, got.Digest)
			require.Zero(t, got.Count)
		})
	}
}

func TestRunListingRejectsUnrepresentableAndChangingPartition(t *testing.T) {
	for _, duration := range []time.Duration{time.Second, 2 * time.Second} {
		calls := 0
		fetch := listingFetch(t, func(context.Context, string, url.Values) (int, []byte, error) {
			calls++
			total := 1000
			if calls > 1 {
				total = 0
			}
			return 200, listingPage(t, total, []json.RawMessage{}), nil
		})
		got, err := ListRunCandidates(context.Background(), 100, listingStart, listingStart.Add(duration), fetch, func([]json.RawMessage) error { return nil })
		require.Error(t, err)
		require.Empty(t, got.Digest)
	}
}

func TestRunListingStagingFailureAndFutureRangeDoNotCertify(t *testing.T) {
	stagingErr := errors.New("staging unavailable")
	fetch := listingFetch(t, func(context.Context, string, url.Values) (int, []byte, error) {
		return 200, listingPage(t, 1, []json.RawMessage{listingRow(t, 1, listingStart, "completed")}), nil
	})
	got, err := ListRunCandidates(context.Background(), 100, listingStart, listingStart.Add(time.Second), fetch, func([]json.RawMessage) error { return stagingErr })
	require.ErrorIs(t, err, stagingErr)
	require.Empty(t, got.Digest)
	_, err = ListRunCandidates(context.Background(), 100, listingStart, time.Now().Add(time.Hour), func(context.Context, string, url.Values) (int, []byte, error) {
		t.Fatal("unfixed range must not start querying")
		return 0, nil, nil
	}, func([]json.RawMessage) error { return nil })
	require.Error(t, err)
}

func TestRunListingCappedPartitionCannotLoseObservedRun(t *testing.T) {
	fetch := listingFetch(t, func(ctx context.Context, path string, q url.Values) (int, []byte, error) {
		if strings.HasSuffix(q.Get("created"), listingStart.Add(time.Second).Format(time.RFC3339)) && strings.HasPrefix(q.Get("created"), listingStart.Format(time.RFC3339)+"..") {
			return 200, listingPage(t, 1000, []json.RawMessage{listingRow(t, 9999, listingStart, "completed")}), nil
		}
		created := listingStart
		offset := 0
		if strings.HasPrefix(q.Get("created"), listingStart.Add(time.Second).Format(time.RFC3339)) {
			created = created.Add(time.Second)
			offset = 500
		}
		number, err := strconv.Atoi(q.Get("page"))
		require.NoError(t, err)
		rows := []json.RawMessage{}
		for i := (number-1)*30 + 1; i <= number*30 && i <= 500; i++ {
			rows = append(rows, listingRow(t, offset+i, created, "completed"))
		}
		return 200, listingPage(t, 500, rows), nil
	})
	got, err := ListRunCandidates(context.Background(), 100, listingStart, listingStart.Add(2*time.Second), fetch, func([]json.RawMessage) error { return nil })
	require.ErrorContains(t, err, "disappeared while partitioning")
	require.Empty(t, got.Digest)
}
