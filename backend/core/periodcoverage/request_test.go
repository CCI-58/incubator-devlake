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

// Package collectionjournal records immutable execution observations. It does not
// assert API pagination completeness, domain-event coverage, or snapshot consistency.
package periodcoverage

import (
	"context"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func sampleRequest() Request {
	return Request{ID: "10000000-0000-0000-0000-000000000001", Instance: "10000000-0000-0000-0000-000000000002", Revision: "10000000-0000-0000-0000-000000000003", Blueprint: 7, Connection: 11, Board: 13, From: time.Date(2026, 11, 16, 0, 0, 0, 0, time.UTC), Until: time.Date(2026, 11, 21, 0, 0, 0, 0, time.UTC)}
}
func TestPeriodRequestRejectsUnboundedAndMismatchedTargets(t *testing.T) {
	r := sampleRequest()
	now := r.Until.Add(time.Hour)
	require.NoError(t, r.Validate(now))
	for _, change := range []func(*Request){func(r *Request) { r.ID = "not-a-request" }, func(r *Request) { r.Until = r.From }, func(r *Request) { r.Until = now.Add(time.Hour) }, func(r *Request) { r.From = r.From.Add(time.Second) }, func(r *Request) { r.From = r.From.Add(-367 * 24 * time.Hour) }, func(r *Request) { r.Board = 0 }} {
		v := r
		change(&v)
		require.Error(t, v.Validate(now))
	}
	_, err := Decode(map[string]interface{}{Option: r, "connectionId": 11, "boardId": 14})
	require.Error(t, err)
	decoded, err := Decode(map[string]interface{}{Option: r, "connectionId": 11, "boardId": 13})
	require.NoError(t, err)
	require.Equal(t, r, *decoded)
}
func TestPeriodConnectionGateCancellationAndIsolation(t *testing.T) {
	opts := map[string]interface{}{"connectionId": 11}
	release, err := LockJira(context.Background(), "jira", opts)
	require.NoError(t, err)
	other, err := LockJira(context.Background(), "jira", map[string]interface{}{"connectionId": 12})
	require.NoError(t, err)
	other()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = LockJira(ctx, "jira", opts)
	require.ErrorIs(t, err, context.Canceled)
	release()
	release() // Idempotent release cannot corrupt the semaphore.
	again, err := LockJira(context.Background(), "jira", opts)
	require.NoError(t, err)
	again()
	gates.Lock()
	defer gates.Unlock()
	require.Empty(t, gates.entries)
}
func TestPeriodSnapshotRejectsDuplicateAndMissingFacts(t *testing.T) {
	r := sampleRequest()
	minutes := uint(1440)
	resolved := r.From
	issue := IssueFacts{ID: "jira:JiraIssue:11:42", Type: "TASK", Status: "DONE", Resolved: &resolved, LeadMinutes: &minutes}
	payload, err := EncodeSnapshot(r, []IssueFacts{issue})
	require.NoError(t, err)
	require.Contains(t, payload, EvidenceType)
	_, err = EncodeSnapshot(r, []IssueFacts{issue, issue})
	require.Error(t, err)
	issue.LeadMinutes = nil
	_, err = EncodeSnapshot(r, []IssueFacts{issue})
	require.Error(t, err)
	payload, err = EncodeSnapshot(r, nil)
	require.NoError(t, err)
	require.Contains(t, payload, `"issues":[]`)
}
