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
	"fmt"
	"net/http"
	"net/url"
	"time"

	coreerrors "github.com/apache/incubator-devlake/core/errors"
	helper "github.com/apache/incubator-devlake/helpers/pluginhelper/api"
)

// NewNormalRunFetch retains the existing worker scheduler for normal run-list
// traffic, while using the EXACT authenticated HTTP transport used by GraphQL.
// Its scheduler must be dedicated to that principal (not a multiplied token-pool
// rate). The owning task releases it after collection. Calls are sequential.
//
// Unlike ApiAsyncClient.DoGetAsync this returns failures directly; that client's
// success-only callback cannot safely be adapted by waiting on a callback channel.
// Missing-target REST must use NewBudgetedFetch instead, reserving every attempt.
func NewNormalRunFetch(endpoint string, client *http.Client, timeout time.Duration,
	scheduler *helper.WorkerScheduler, maxRetry int,
) (Fetch, error) {
	if scheduler == nil || maxRetry < 0 || maxRetry > 100 {
		return nil, fmt.Errorf("invalid GitHub run-list scheduler")
	}
	fetch, err := NewBudgetedFetch(endpoint, client, timeout, func(ctx context.Context) (bool, error) {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		ran := false
		// SubmitBlocking waits for the scheduler's actual ticker. NextTick only
		// starts a goroutine; using it here would bypass normal request pacing.
		scheduler.SubmitBlocking(func() coreerrors.Error { ran = true; return nil })
		if err := scheduler.WaitAsync(); err != nil {
			return false, err
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if !ran {
			return false, fmt.Errorf("GitHub run-list scheduler did not execute")
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, path string, query url.Values) (int, []byte, error) {
		for attempt := 0; ; attempt++ {
			status, body, err := fetch(ctx, path, query)
			if ctx == nil {
				return status, body, err
			}
			if ctx.Err() != nil {
				return 0, nil, ctx.Err()
			}
			retry := err != nil || status == http.StatusTooManyRequests || status >= 500
			if !retry || attempt >= maxRetry {
				return status, body, err
			}
		}
	}, nil
}
