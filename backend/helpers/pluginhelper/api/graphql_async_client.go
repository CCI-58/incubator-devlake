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
	requestTimeout   time.Duration
	waitRetry        func(context.Context, time.Duration) error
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
	// Preserve the legacy attempt count and interval. CCI does not automatically
	// retry every failed collection, so shortening this window loses recovery.
	retry, err := utils.StrToIntOr(taskCtx.GetConfig("API_RETRY"), 3)
	if err != nil || retry < 1 {
		return nil, errors.BadInput.New("API_RETRY must be a positive integer")
	}
	waitBeforeRetry := 30 * time.Second
	requestTimeout := defaultTimeout
	if configured := taskCtx.GetConfig("API_TIMEOUT"); configured != "" {
		timeout, parseErr := time.ParseDuration(configured)
		if parseErr != nil || timeout <= 0 {
			return nil, errors.BadInput.New("API_TIMEOUT must be a positive duration")
		}
		waitBeforeRetry = timeout // historical configuration contract
		requestTimeout = timeout
	}
	ctxWithCancel, cancel := context.WithCancel(taskCtx.GetContext())
	graphqlAsyncClient := &GraphqlAsyncClient{
		ctx:              ctxWithCancel,
		cancel:           cancel,
		client:           graphqlClient,
		logger:           logger,
		rateExhaustCond:  sync.NewCond(&sync.Mutex{}),
		getRateRemaining: getRateRemaining,
		requestTimeout:   requestTimeout,
		waitRetry:        waitGraphqlRetry,
	}
	graphqlAsyncClient.SetMaxRetry(retry, waitBeforeRetry)
	if getRateRemaining != nil {
		rateRemaining, resetAt, rateErr := graphqlAsyncClient.queryRateRemaining()
		if rateErr != nil {
			cancel()
			return nil, rateErr
		}
		graphqlAsyncClient.updateRateRemaining(rateRemaining, resetAt)
	}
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
			newRateRemaining, newResetAt, err := apiClient.queryRateRemaining()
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
	return apiClient.query(q, variables, nil)
}

// QueryWithMetadata retains the error type/path discarded by the GraphQL decoder.
// It requires a GraphqlMetadataTransport on the same authenticated HTTP client.
func (apiClient *GraphqlAsyncClient) QueryWithMetadata(q interface{}, variables map[string]interface{}) ([]GraphqlDataError, error) {
	metadata := &graphqlMetadata{}
	dataErrors, err := apiClient.query(q, variables, metadata)
	if err != nil {
		return nil, err
	}
	if !metadata.captured || len(dataErrors) != len(metadata.errors) {
		return nil, fmt.Errorf("GraphQL error metadata unavailable")
	}
	return metadata.errors, nil
}

func (apiClient *GraphqlAsyncClient) query(q interface{}, variables map[string]interface{}, metadata *graphqlMetadata) ([]graphql.DataError, error) {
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
		requestCtx, cancel := context.WithTimeout(apiClient.ctx, apiClient.requestTimeout)
		if metadata != nil {
			*metadata = graphqlMetadata{}
			requestCtx = context.WithValue(requestCtx, graphqlMetadataKey{}, metadata)
		}
		dataErrors, err := apiClient.client.Query(requestCtx, q, variables)
		cancel()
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
		apiClient.logger.Warn(err, "retry #%d graphql calling after %s", attempt+1, apiClient.waitBeforeRetry)
		if err := apiClient.waitRetry(apiClient.ctx, apiClient.waitBeforeRetry); err != nil {
			return nil, err
		}
	}
	return nil, errors.Default.Wrap(lastErr, fmt.Sprintf("GraphQL query failed after %d attempts", apiClient.maxRetry))
}

// Bound both initial and periodic rate queries, using the same cancellation scope.
func (apiClient *GraphqlAsyncClient) queryRateRemaining() (int, *time.Time, errors.Error) {
	ctx, cancel := context.WithTimeout(apiClient.ctx, apiClient.requestTimeout)
	defer cancel()
	return apiClient.getRateRemaining(ctx, apiClient.client, apiClient.logger)
}

func waitGraphqlRetry(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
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
