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
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	helper "github.com/apache/incubator-devlake/helpers/pluginhelper/api"
	"github.com/apache/incubator-devlake/impls/logruslog"
	"github.com/stretchr/testify/require"
)

func TestNormalRunFetchRetriesWithTheSameTransportAndStopsOnAccessFailure(t *testing.T) {
	for _, status := range []int{503, 429, 404, 403} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if requests.Add(1) == 1 {
					w.WriteHeader(status)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"total_count":0,"workflow_runs":[]}`))
			}))
			defer server.Close()
			scheduler, err := helper.NewWorkerScheduler(context.Background(), 1, time.Millisecond, logruslog.Global)
			require.Nil(t, err)
			defer scheduler.Release()
			fetch, createErr := NewNormalRunFetch(server.URL, server.Client(), time.Second, scheduler, 2)
			require.NoError(t, createErr)
			got, _, fetchErr := fetch(context.Background(), "repos/owner/repo/actions/runs", nil)
			require.NoError(t, fetchErr)
			if status == 503 || status == 429 {
				require.Equal(t, 200, got)
				require.EqualValues(t, 2, requests.Load())
			} else {
				require.Equal(t, status, got)
				require.EqualValues(t, 1, requests.Load())
			}
		})
	}
}

func TestNormalRunFetchCancelledSchedulerNeverHangsForMissingCallback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	scheduler, err := helper.NewWorkerScheduler(ctx, 1, time.Millisecond, logruslog.Global)
	require.Nil(t, err)
	defer scheduler.Release()
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1) }))
	defer server.Close()
	fetch, createErr := NewNormalRunFetch(server.URL, server.Client(), time.Second, scheduler, 2)
	require.NoError(t, createErr)
	cancel()
	_, _, fetchErr := fetch(ctx, "repositories/100", nil)
	require.ErrorIs(t, fetchErr, context.Canceled)
	require.Zero(t, requests.Load())
}
