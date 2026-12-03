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

package api

import (
	"context"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/log"
	"github.com/apache/incubator-devlake/core/plugin"
	"github.com/apache/incubator-devlake/impls/logruslog"
	"github.com/merico-dev/graphql"
	"github.com/stretchr/testify/require"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

type graphqlTestTask struct {
	plugin.TaskContext
	ctx context.Context
}

func (t graphqlTestTask) GetContext() context.Context { return t.ctx }
func (t graphqlTestTask) GetConfig(key string) string {
	if key == "API_TIMEOUT" {
		return "120s"
	}
	return ""
}
func testGraphqlClient(t *testing.T, ctx context.Context, handler http.HandlerFunc) *GraphqlAsyncClient {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client, err := CreateAsyncGraphqlClient(graphqlTestTask{ctx: ctx}, graphql.NewClient(server.URL, server.Client()), logruslog.Global, nil)
	require.NoError(t, err)
	t.Cleanup(client.Release)
	return client
}
func TestGraphqlRetriesDoNotUseRequestTimeout(t *testing.T) {
	var calls atomic.Int32
	c := testGraphqlClient(t, context.Background(), func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(502)
			return
		}
		_, _ = w.Write([]byte(`{"data":{"name":"ok"}}`))
	})
	attempts, delay := c.GetMaxRetry()
	require.Equal(t, 3, attempts)
	require.Equal(t, time.Second, delay)
	c.SetMaxRetry(3, time.Millisecond)
	q := struct{ Name string }{}
	_, err := c.Query(&q, nil)
	require.NoError(t, err)
	require.Equal(t, "ok", q.Name)
	require.EqualValues(t, 2, calls.Load())
}
func TestGraphqlLastFailureHasNoRetrySleep(t *testing.T) {
	c := testGraphqlClient(t, context.Background(), func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(502) })
	c.SetMaxRetry(1, time.Hour)
	done := make(chan error, 1)
	go func() { _, err := c.Query(&struct{ Name string }{}, nil); done <- err }()
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("slept after final attempt")
	}
}
func TestGraphqlCancellationInterruptsRetryAndRateWait(t *testing.T) {
	for _, rateWait := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		requested := make(chan struct{}, 1)
		c := testGraphqlClient(t, ctx, func(w http.ResponseWriter, r *http.Request) { requested <- struct{}{}; w.WriteHeader(502) })
		c.SetMaxRetry(3, time.Hour)
		if rateWait {
			c.getRateRemaining = func(context.Context, *graphql.Client, log.Logger) (int, *time.Time, errors.Error) { return 0, nil, nil }
		}
		done := make(chan error, 1)
		go func() { _, err := c.Query(&struct{ Name string }{}, nil); done <- err }()
		if !rateWait {
			<-requested
		}
		cancel()
		select {
		case err := <-done:
			require.ErrorIs(t, err, context.Canceled)
		case <-time.After(2 * time.Second):
			t.Fatal("cancellation hung")
		}
	}
}
func TestCancelledNextTickBalancesWaitGroup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := testGraphqlClient(t, ctx, func(http.ResponseWriter, *http.Request) {})
	checked := make(chan error, 1)
	c.NextTick(func() errors.Error { t.Error("cancelled task ran"); return nil }, func(err error) { checked <- err })
	done := make(chan struct{})
	go func() { c.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Wait hung")
	}
	require.ErrorIs(t, <-checked, context.Canceled)
}

func TestGraphqlRateRefreshFailureEndsWaitingQuery(t *testing.T) {
	c := testGraphqlClient(t, context.Background(), func(http.ResponseWriter, *http.Request) { t.Error("query ran without rate capacity") })
	c.getRateRemaining = func(context.Context, *graphql.Client, log.Logger) (int, *time.Time, errors.Error) { return 0, nil, nil }
	done := make(chan error, 1)
	go func() { _, err := c.Query(&struct{ Name string }{}, nil); done <- err }()
	expected := errors.Default.New("rate endpoint unavailable")
	c.failRateRefresh(expected)
	select {
	case err := <-done:
		require.Same(t, expected, err)
	case <-time.After(2 * time.Second):
		t.Fatal("rate failure left query waiting")
	}
}

func TestGraphqlRetryBackoffIsBounded(t *testing.T) {
	for attempt, seconds := range []int{1, 2, 4, 8, 16, 30, 30, 30} {
		require.Equal(t, time.Duration(seconds)*time.Second, graphqlRetryDelay(time.Second, attempt))
	}
	require.Equal(t, 30*time.Second, graphqlRetryDelay(time.Hour, 1000000))
	require.Equal(t, time.Duration(0), graphqlRetryDelay(0, 1000000))
	require.Equal(t, 2*time.Millisecond, graphqlRetryDelay(time.Millisecond, 1))
}
