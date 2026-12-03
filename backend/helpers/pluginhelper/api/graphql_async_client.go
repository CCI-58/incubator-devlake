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
	"github.com/apache/incubator-devlake/core/utils"
	"sync"
	"time"

	"github.com/merico-dev/graphql"
)

// GraphqlAsyncClient send graphql one by one
type GraphqlAsyncClient struct {
	ctx       context.Context
	cancel    context.CancelFunc
	client    *graphql.Client
	logger    log.Logger
	mu        sync.Mutex
	waitGroup sync.WaitGroup

	maxRetry         int
	waitBeforeRetry  time.Duration
	rateExhaustCond  *sync.Cond
	rateError        error
	rateRemaining    int
	getRateRemaining func(context.Context, *graphql.Client, log.Logger) (rateRemaining int, resetAt *time.Time, err errors.Error)
	getRateCost      func(q interface{}) int
}

// CreateAsyncGraphqlClient creates a new GraphqlAsyncClient
func CreateAsyncGraphqlClient(
	taskCtx plugin.TaskContext,
	graphqlClient *graphql.Client,
	logger log.Logger,
	getRateRemaining func(context.Context, *graphql.Client, log.Logger) (rateRemaining int, resetAt *time.Time, err errors.Error),
) (*GraphqlAsyncClient, errors.Error) {
	ctxWithCancel, cancel := context.WithCancel(taskCtx.GetContext())
	graphqlAsyncClient := &GraphqlAsyncClient{
		ctx:              ctxWithCancel,
		cancel:           cancel,
		client:           graphqlClient,
		logger:           logger,
		rateExhaustCond:  sync.NewCond(&sync.Mutex{}),
		rateRemaining:    0,
		getRateRemaining: getRateRemaining,
	}

	if getRateRemaining != nil {
		rateRemaining, resetAt, err := getRateRemaining(taskCtx.GetContext(), graphqlClient, logger)
		if err != nil {
			cancel()
			return nil, err
		}
		graphqlAsyncClient.updateRateRemaining(rateRemaining, resetAt)
	}

	// HTTP timeouts bound a request; they must not become a delay between attempts.
	retry, err := utils.StrToIntOr(taskCtx.GetConfig("API_RETRY"), 3)
	if err != nil || retry < 1 {
		cancel()
		return nil, errors.BadInput.New("API_RETRY must be a positive integer")
	}
	graphqlAsyncClient.SetMaxRetry(retry, time.Second)
	go func() {
		<-ctxWithCancel.Done()
		graphqlAsyncClient.rateExhaustCond.L.Lock()
		graphqlAsyncClient.rateExhaustCond.Broadcast()
		graphqlAsyncClient.rateExhaustCond.L.Unlock()
	}()

	return graphqlAsyncClient, nil
}

// GetMaxRetry returns the maximum retry attempts for a request
func (apiClient *GraphqlAsyncClient) GetMaxRetry() (int, time.Duration) {
	return apiClient.maxRetry, apiClient.waitBeforeRetry
}

// SetMaxRetry sets the maximum retry attempts for a request
func (apiClient *GraphqlAsyncClient) SetMaxRetry(
	maxRetry int,
	waitBeforeRetry time.Duration,
) {
	apiClient.maxRetry = maxRetry
	apiClient.waitBeforeRetry = waitBeforeRetry
}

// updateRateRemaining call getRateRemaining to update rateRemaining periodically
func (apiClient *GraphqlAsyncClient) updateRateRemaining(rateRemaining int, resetAt *time.Time) {
	apiClient.rateExhaustCond.L.Lock()
	apiClient.rateRemaining = rateRemaining
	if rateRemaining > 0 {
		apiClient.rateExhaustCond.Signal()
	}
	apiClient.rateExhaustCond.L.Unlock()
	go func() {
		nextDuring := 3 * time.Minute
		if resetAt != nil && resetAt.After(time.Now()) {
			nextDuring = time.Until(*resetAt)
		}
		select {
		case <-apiClient.ctx.Done():
			// finish go routine when context done
			return
		case <-time.After(nextDuring):
			newRateRemaining, newResetAt, err := apiClient.getRateRemaining(apiClient.ctx, apiClient.client, apiClient.logger)
			if err != nil {
				if apiClient.ctx.Err() != nil {
					return
				}
				apiClient.logger.Warn(err, "could not refresh GraphQL rate limit")
				apiClient.failRateRefresh(err)
				return
			}
			apiClient.updateRateRemaining(newRateRemaining, newResetAt)
		}
	}()
}

// A failed rate-limit refresh must not leave collection waiting indefinitely.
func (apiClient *GraphqlAsyncClient) failRateRefresh(err error) {
	apiClient.rateExhaustCond.L.Lock()
	defer apiClient.rateExhaustCond.L.Unlock()
	apiClient.rateError = err
	apiClient.rateExhaustCond.Broadcast()
}

// SetGetRateCost to calculate how many rate cost
// if not set, all query just cost 1
func (apiClient *GraphqlAsyncClient) SetGetRateCost(getRateCost func(q interface{}) int) {
	apiClient.getRateCost = getRateCost
}

// Query send a graphql request when get lock
// []graphql.DataError are the errors returned in response body
// errors.Error is other error
func (apiClient *GraphqlAsyncClient) Query(q interface{}, variables map[string]interface{}) ([]graphql.DataError, error) {
	apiClient.waitGroup.Add(1)
	defer apiClient.waitGroup.Done()
	apiClient.mu.Lock()
	defer apiClient.mu.Unlock()

	apiClient.rateExhaustCond.L.Lock()
	for apiClient.getRateRemaining != nil && apiClient.rateRemaining <= 0 && apiClient.ctx.Err() == nil && apiClient.rateError == nil {
		apiClient.logger.Info(`rate limit remaining exhausted, waiting for next period.`)
		apiClient.rateExhaustCond.Wait()
	}
	rateErr := apiClient.rateError
	apiClient.rateExhaustCond.L.Unlock()
	if rateErr != nil {
		return nil, rateErr
	}

	var lastErr error
	for attempt := 0; attempt < apiClient.maxRetry; attempt++ {
		if err := apiClient.ctx.Err(); err != nil {
			return nil, err
		}
		dataErrors, err := apiClient.client.Query(apiClient.ctx, q, variables)
		if err == nil {
			cost := 1
			if apiClient.getRateCost != nil {
				cost = apiClient.getRateCost(q)
			}
			apiClient.rateExhaustCond.L.Lock()
			apiClient.rateRemaining -= cost
			apiClient.rateExhaustCond.L.Unlock()
			return dataErrors, nil
		}
		lastErr = err
		if attempt+1 == apiClient.maxRetry {
			break
		}
		delay := graphqlRetryDelay(apiClient.waitBeforeRetry, attempt)
		apiClient.logger.Warn(err, "retry #%d graphql calling after %s", attempt+1, delay)
		timer := time.NewTimer(delay)
		select {
		case <-apiClient.ctx.Done():
			timer.Stop()
			return nil, apiClient.ctx.Err()
		case <-timer.C:
		}
	}
	return nil, errors.Default.Wrap(lastErr, fmt.Sprintf("GraphQL query failed after %d attempts", apiClient.maxRetry))
}

// Keep transient failures from causing rapid retries without reusing the HTTP timeout.
func graphqlRetryDelay(initial time.Duration, attempt int) time.Duration {
	const maximum = 30 * time.Second
	if initial <= 0 {
		return 0
	}
	delay := initial
	for i := 0; i < attempt && delay < maximum; i++ {
		if delay >= maximum/2 {
			return maximum
		}
		delay *= 2
	}
	if delay > maximum {
		return maximum
	}
	return delay
}

// NextTick to return the NextTick of scheduler
func (apiClient *GraphqlAsyncClient) NextTick(task func() errors.Error, taskErrorChecker func(err error)) {
	// to make sure task will be enqueued
	apiClient.waitGroup.Add(1)
	go func() {
		defer apiClient.waitGroup.Done()
		if err := apiClient.ctx.Err(); err != nil {
			taskErrorChecker(err)
			return
		}
		taskErrorChecker(task())
	}()
}

// Wait blocks until all async requests were done
func (apiClient *GraphqlAsyncClient) Wait() {
	apiClient.waitGroup.Wait()
}

// Release will release the ApiAsyncClient with scheduler
func (apiClient *GraphqlAsyncClient) Release() {
	apiClient.cancel()
}
