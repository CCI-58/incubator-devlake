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
	"fmt"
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
	ctx    context.Context
	config map[string]string
}

func (t graphqlTestTask) GetContext() context.Context { return t.ctx }
func (t graphqlTestTask) GetConfig(key string) string {
	if t.config != nil {
		return t.config[key]
	}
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
func TestGraphqlRetriesPreserveConfiguredInterval(t *testing.T) {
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
	require.Equal(t, 120*time.Second, delay)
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

// Advance only retry waits, not wall-clock time: exercise the actual HTTP query
// path against outages the former 1s/2s policy could never survive.
func TestGraphqlLegacyRecoveryWindow(t *testing.T) {
	for _, recoveryAt := range []int64{90, 180, 300} {
		t.Run(fmt.Sprint(recoveryAt), func(t *testing.T) {
			var elapsed atomic.Int64
			var calls atomic.Int32
			c := testGraphqlClient(t, context.Background(), func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if elapsed.Load() < recoveryAt {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				_, _ = w.Write([]byte(`{"data":{"name":"recovered"}}`))
			})
			var waits []time.Duration
			c.waitRetry = func(ctx context.Context, delay time.Duration) error {
				waits = append(waits, delay)
				elapsed.Add(int64(delay / time.Second))
				return ctx.Err()
			}
			q := struct{ Name string }{}
			_, err := c.Query(&q, nil)
			if recoveryAt > 240 {
				require.Error(t, err)
				require.Empty(t, q.Name)
			} else {
				require.NoError(t, err)
				require.Equal(t, "recovered", q.Name)
			}
			expectedCalls := int32(3)
			if recoveryAt == 90 {
				expectedCalls = 2
			}
			require.Equal(t, expectedCalls, calls.Load())
			require.Len(t, waits, int(expectedCalls)-1)
			for _, wait := range waits {
				require.Equal(t, 120*time.Second, wait)
			}
		})
	}
}

func TestGraphqlConfigValidatedBeforeNetwork(t *testing.T) {
	for _, config := range []map[string]string{
		{"API_RETRY": "0"}, {"API_RETRY": "invalid"},
		{"API_TIMEOUT": "0s"}, {"API_TIMEOUT": "-1s"}, {"API_TIMEOUT": "invalid"},
	} {
		_, err := CreateAsyncGraphqlClient(graphqlTestTask{ctx: context.Background(), config: config}, nil, logruslog.Global,
			func(context.Context, *graphql.Client, log.Logger) (int, *time.Time, errors.Error) {
				t.Error("invalid configuration reached network")
				return 0, nil, nil
			})
		require.Error(t, err)
	}
	c, err := CreateAsyncGraphqlClient(graphqlTestTask{ctx: context.Background(), config: map[string]string{}}, nil, logruslog.Global, nil)
	require.NoError(t, err)
	defer c.Release()
	attempts, delay := c.GetMaxRetry()
	require.Equal(t, 3, attempts)
	require.Equal(t, 30*time.Second, delay)
	require.Equal(t, defaultTimeout, c.requestTimeout)
}

func TestGraphqlRequestDeadlineAndRelease(t *testing.T) {
	for _, release := range []bool{false, true} {
		t.Run(fmt.Sprint(release), func(t *testing.T) {
			started := make(chan struct{})
			c := testGraphqlClient(t, context.Background(), func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				close(started)
				select {
				case <-r.Context().Done():
				case <-time.After(2 * time.Second):
				}
			})
			c.SetMaxRetry(1, time.Hour)
			c.requestTimeout = 50 * time.Millisecond
			if release {
				c.requestTimeout = time.Hour
			}
			done := make(chan error, 1)
			go func() { _, err := c.Query(&struct{ Name string }{}, nil); done <- err }()
			select {
			case <-started:
			case <-time.After(2 * time.Second):
				t.Fatal("HTTP request did not start")
			}
			if release {
				c.Release()
			}
			select {
			case err := <-done:
				require.Error(t, err)
			case <-time.After(time.Second):
				t.Fatal("in-flight query ignored timeout/cancellation")
			}
		})
	}
}

func TestGraphqlRateRequestsReceiveDeadline(t *testing.T) {
	var calls int
	callback := func(ctx context.Context, _ *graphql.Client, _ log.Logger) (int, *time.Time, errors.Error) {
		calls++
		deadline, ok := ctx.Deadline()
		require.True(t, ok)
		require.True(t, time.Until(deadline) <= 50*time.Millisecond)
		if calls == 1 {
			return 100, nil, nil
		}
		<-ctx.Done()
		return 0, nil, errors.Convert(ctx.Err())
	}
	c, err := CreateAsyncGraphqlClient(graphqlTestTask{ctx: context.Background(), config: map[string]string{"API_TIMEOUT": "50ms"}}, nil, logruslog.Global, callback)
	require.NoError(t, err)
	defer c.Release()
	_, _, err = c.queryRateRemaining()
	require.Error(t, err)
	require.Equal(t, 2, calls)
}
