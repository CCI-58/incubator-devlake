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
package tasks

import (
	"github.com/apache/incubator-devlake/core/periodcoverage"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestPeriodPagesRequireCompleteStableMembership(t *testing.T) {
	a := newIssuePeriodAudit("bounded")
	require.NoError(t, a.observe([]byte(`{"total":2,"startAt":0,"issues":[{"id":"1","fields":{"x":1}}]}`)))
	_, err := a.fingerprint()
	require.Error(t, err)
	require.NoError(t, a.observe([]byte(`{"total":2,"startAt":1,"issues":[{"id":"2","fields":{"x":2}}]}`)))
	first, err := a.fingerprint()
	require.NoError(t, err)
	b := newIssuePeriodAudit("bounded")
	require.NoError(t, b.observe([]byte(`{"startAt":0,"total":2,"issues":[{"fields":{"x":1},"id":"1"},{"id":"2","fields":{"x":2}}]}`)))
	second, err := b.fingerprint()
	require.NoError(t, err)
	require.Equal(t, first, second)
	require.Error(t, a.observe([]byte(`{"total":2,"startAt":2,"issues":[{"id":"2"}]}`)))
	c := newIssuePeriodAudit("bounded")
	require.NoError(t, c.observe([]byte(`{"total":0,"startAt":0,"issues":[]}`)))
	_, err = c.fingerprint()
	require.NoError(t, err)
	require.Error(t, c.observe([]byte(`{"total":1,"startAt":1,"issues":[{"id":"1"}]}`)))
}
func TestPeriodJQLUsesResolutionWindowAndKeepsCreationBeforeWindow(t *testing.T) {
	r := periodcoverage.Request{From: time.Date(2026, 11, 16, 0, 0, 0, 0, time.UTC), Until: time.Date(2026, 11, 21, 0, 0, 0, 0, time.UTC)}
	got := periodIssueJQL(&r, time.FixedZone("JST", 9*3600))
	require.Equal(t, "resolutiondate >= '2026/11/16 09:00' AND resolutiondate < '2026/11/21 09:00' ORDER BY created ASC, id ASC", got)
	require.NotContains(t, got, "created >=")
}
