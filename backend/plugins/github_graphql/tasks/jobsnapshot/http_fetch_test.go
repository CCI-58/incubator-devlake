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
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type fetchTransportFunc func(*http.Request) (*http.Response, error)

func (f fetchTransportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestBudgetedFetchUsesOwningTransportAndCountsEveryAttempt(t *testing.T) {
	calls, reservations := 0, 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		require.Equal(t, "Bearer owning-principal", r.Header.Get("Authorization"))
		require.Equal(t, "/api/v3/repos/owner/repo/actions/runs", r.URL.Path)
		require.Equal(t, "2", r.URL.Query().Get("page"))
		w.WriteHeader(500)
	}))
	defer server.Close()
	client := server.Client()
	transport := client.Transport
	client.Transport = fetchTransportFunc(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		r.Header.Set("Authorization", "Bearer owning-principal")
		return transport.RoundTrip(r)
	})
	fetch, err := NewBudgetedFetch(server.URL+"/api/v3/", client, time.Second, func(context.Context) (bool, error) { reservations++; return reservations <= 2, nil })
	require.NoError(t, err)
	for i := 0; i < 2; i++ {
		status, _, e := fetch(context.Background(), "repos/owner/repo/actions/runs", url.Values{"page": {"2"}})
		require.NoError(t, e)
		require.Equal(t, 500, status)
	}
	_, _, err = fetch(context.Background(), "repos/owner/repo/actions/runs", nil)
	require.ErrorIs(t, err, ErrProbeBudget)
	require.Equal(t, 3, reservations)
	require.Equal(t, 2, calls)
	require.Zero(t, client.Timeout, "shared GraphQL client settings must not change")
	require.Nil(t, client.CheckRedirect)
}

func TestBudgetedFetchNeverFollowsRedirectsOrEscapesBase(t *testing.T) {
	calls, reservations := 0, 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Location", "/new-location")
		w.WriteHeader(http.StatusFound)
	}))
	defer server.Close()
	fetch, err := NewBudgetedFetch(server.URL+"/api/v3", server.Client(), time.Second, func(context.Context) (bool, error) { reservations++; return true, nil })
	require.NoError(t, err)
	status, _, err := fetch(context.Background(), "repositories/100", nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusFound, status)
	for _, bad := range []string{"https://other.test/", "//other.test/", "/api/v3/repos/a/b", "../repos/a/b", "repos/a/../b", "repos/a?secret=x", "repos/a#fragment", "repos/%2e%2e/b"} {
		_, _, err = fetch(context.Background(), bad, nil)
		require.Error(t, err)
	}
	require.Equal(t, 1, calls)
	require.Equal(t, 1, reservations)
}

func TestBudgetedFetchCancellationAndReservationFailureSendNothing(t *testing.T) {
	calls, reservations := 0, 0
	client := &http.Client{Transport: fetchTransportFunc(func(*http.Request) (*http.Response, error) { calls++; return nil, fmt.Errorf("must not send") })}
	reserveErr := errors.New("budget database unavailable")
	fetch, err := NewBudgetedFetch("https://api.github.com/", client, time.Second, func(context.Context) (bool, error) { reservations++; return false, reserveErr })
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err = fetch(ctx, "repositories/100", nil)
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, reservations)
	_, _, err = fetch(context.Background(), "repositories/100", nil)
	require.ErrorIs(t, err, reserveErr)
	require.Equal(t, 1, reservations)
	require.Zero(t, calls)
}

func TestBudgetedFetchDoesNotExposeTransportSecrets(t *testing.T) {
	client := &http.Client{Transport: fetchTransportFunc(func(*http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("proxy https://user:private-token@proxy.test failed")
	})}
	fetch, err := NewBudgetedFetch("https://api.github.com/", client, time.Second, func(context.Context) (bool, error) { return true, nil })
	require.NoError(t, err)
	_, _, err = fetch(context.Background(), "repositories/100", nil)
	require.Error(t, err)
	require.False(t, strings.Contains(err.Error(), "private-token"))
	require.NotErrorIs(t, err, ErrProbeBudget)
}
