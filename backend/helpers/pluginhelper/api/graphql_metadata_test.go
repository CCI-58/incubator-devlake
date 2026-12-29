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
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/apache/incubator-devlake/impls/logruslog"
	"github.com/merico-dev/graphql"
	"github.com/stretchr/testify/require"
)

func TestGraphqlMetadataKeepsTypeAndPathWithoutChangingData(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"name":"healthy"},"errors":[{"message":"opaque","type":"NOT_FOUND","path":["node_1","checkRuns","nodes",2]}]}`))
	}))
	defer server.Close()
	httpClient := server.Client()
	httpClient.Transport = GraphqlMetadataTransport{Base: httpClient.Transport}
	client, createErr := CreateAsyncGraphqlClient(graphqlTestTask{ctx: context.Background()}, graphql.NewClient(server.URL, httpClient), logruslog.Global, nil)
	require.NoError(t, createErr)
	defer client.Release()
	q := struct{ Name string }{}
	details, err := client.QueryWithMetadata(&q, nil)
	require.NoError(t, err)
	require.Equal(t, "healthy", q.Name)
	require.Len(t, details, 1)
	require.Equal(t, "NOT_FOUND", details[0].Type)
	require.Equal(t, `"node_1"`, string(details[0].Path[0]))
	require.Equal(t, "2", string(details[0].Path[3]))
	// Legacy callers retain the same decoder and error policy.
	old, err := client.Query(&q, nil)
	require.NoError(t, err)
	require.Len(t, old, 1)
	require.Equal(t, "opaque", old[0].Message)
}

func TestGraphqlMetadataRequiresMatchingTransport(t *testing.T) {
	client := testGraphqlClient(t, context.Background(), func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"name":"healthy"}}`))
	})
	_, err := client.QueryWithMetadata(&struct{ Name string }{}, nil)
	require.ErrorContains(t, err, "metadata unavailable")
}

func TestGraphqlMetadataResetsBetweenRequestsAndRetries(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch calls {
		case 1:
			_, _ = w.Write([]byte(`{"data":{"name":""},"errors":[{"type":"FORBIDDEN","message":"opaque","path":["name"]}]}`))
		case 2:
			w.WriteHeader(502)
		default:
			_, _ = w.Write([]byte(`{"data":{"name":"recovered"}}`))
		}
	}))
	defer server.Close()
	h := server.Client()
	h.Transport = GraphqlMetadataTransport{Base: h.Transport}
	c, createErr := CreateAsyncGraphqlClient(graphqlTestTask{ctx: context.Background()}, graphql.NewClient(server.URL, h), logruslog.Global, nil)
	require.NoError(t, createErr)
	defer c.Release()
	c.SetMaxRetry(2, time.Millisecond)
	q := struct{ Name string }{}
	first, err := c.QueryWithMetadata(&q, nil)
	require.NoError(t, err)
	require.Len(t, first, 1)
	second, err := c.QueryWithMetadata(&q, nil)
	require.NoError(t, err)
	require.Empty(t, second)
	require.Equal(t, "recovered", q.Name)
}

func TestGraphqlMetadataRootNullEvidence(t *testing.T) {
	for _, value := range []string{`null`, `{}`} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"data":{"node":` + value + `},"errors":[{"type":"NOT_FOUND","message":"opaque","path":["node"]}]}`))
		}))
		h := server.Client()
		h.Transport = GraphqlMetadataTransport{Base: h.Transport}
		c, e := CreateAsyncGraphqlClient(graphqlTestTask{ctx: context.Background()}, graphql.NewClient(server.URL, h), logruslog.Global, nil)
		require.NoError(t, e)
		q := struct{ Node struct{ Id string } }{}
		details, err := c.QueryWithMetadata(&q, nil)
		require.NoError(t, err)
		require.Len(t, details, 1)
		require.Equal(t, value == "null", details[0].NodeNull)
		c.Release()
		server.Close()
	}
}
