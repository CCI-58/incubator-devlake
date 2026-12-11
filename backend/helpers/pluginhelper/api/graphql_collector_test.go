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
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/log"
	"github.com/apache/incubator-devlake/core/plugin"
	"github.com/apache/incubator-devlake/impls/logruslog"
	"github.com/merico-dev/graphql"
	"github.com/stretchr/testify/require"
)

type parserDal struct {
	dal.Dal
	saved int
}

func (d *parserDal) Create(interface{}, ...dal.Clause) errors.Error { d.saved++; return nil }

type parserContext struct {
	plugin.SubTaskContext
	db dal.Dal
}

func (c parserContext) GetDal() dal.Dal       { return c.db }
func (c parserContext) GetLogger() log.Logger { return logruslog.Global }
func (c parserContext) IncProgress(int)       {}
func TestGraphqlParserErrorSurvivesSavingPartialRows(t *testing.T) {
	for _, finish := range []bool{false, true} {
		client := testGraphqlClient(t, context.Background(), func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"data":{"name":"ok"}}`)) })
		db := &parserDal{}
		parseErr := errors.Default.New("failed on next suite page")
		if finish {
			parseErr = ErrFinishCollect
		}
		collector := &GraphqlCollector{
			RawDataSubTask: &RawDataSubTask{table: "raw_test", params: "{}"},
			args: &GraphqlCollectorArgs{
				RawDataSubTaskArgs: RawDataSubTaskArgs{Ctx: parserContext{db: db}},
				GraphqlClient:      client,
				BuildQuery: func(*GraphqlRequestData) (interface{}, map[string]interface{}, error) {
					return &struct{ Name string }{}, nil, nil
				},
				ResponseParser: func(interface{}) ([]json.RawMessage, errors.Error) {
					return []json.RawMessage{json.RawMessage(`{"name":"ok"}`)}, parseErr
				},
			},
		}
		called := false
		collector.fetchAsync(&GraphqlRequestData{}, func(interface{}) errors.Error { called = true; return nil })
		require.Equal(t, 1, db.saved)
		require.False(t, called)
		require.Equal(t, !finish, collector.HasError())
	}
}

func TestGraphqlCollectorTolerateQueryError(t *testing.T) {
	tolerateResourceNotAccessible := func(e graphql.DataError) bool {
		return strings.Contains(e.Message, "Resource not accessible")
	}
	forbiddenBody := `{"data":{"name":"ok"},"errors":[{"message":"Resource not accessible by personal access token"}]}`
	cases := []struct {
		name            string
		body            string
		tolerate        func(graphql.DataError) bool
		wantSaved       int
		wantHandlerCall bool
		wantHasError    bool
	}{
		{
			name:            "tolerated FORBIDDEN error keeps collecting the partial response",
			body:            forbiddenBody,
			tolerate:        tolerateResourceNotAccessible,
			wantSaved:       1,
			wantHandlerCall: true,
			wantHasError:    false,
		},
		{
			name:            "non-tolerated error still fails the subtask",
			body:            `{"data":{"name":"ok"},"errors":[{"message":"Something went wrong"}]}`,
			tolerate:        tolerateResourceNotAccessible,
			wantSaved:       0,
			wantHandlerCall: false,
			wantHasError:    true,
		},
		{
			name:            "mix of tolerated and fatal errors fails the subtask",
			body:            `{"data":{"name":"ok"},"errors":[{"message":"Resource not accessible by personal access token"},{"message":"rate limit exceeded"}]}`,
			tolerate:        tolerateResourceNotAccessible,
			wantSaved:       0,
			wantHandlerCall: false,
			wantHasError:    true,
		},
		{
			name:            "nil predicate preserves fail-on-any-error behaviour",
			body:            forbiddenBody,
			tolerate:        nil,
			wantSaved:       0,
			wantHandlerCall: false,
			wantHasError:    true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := tc.body
			client := testGraphqlClient(t, context.Background(), func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) })
			db := &parserDal{}
			collector := &GraphqlCollector{
				RawDataSubTask: &RawDataSubTask{table: "raw_test", params: "{}"},
				args: &GraphqlCollectorArgs{
					RawDataSubTaskArgs: RawDataSubTaskArgs{Ctx: parserContext{db: db}},
					GraphqlClient:      client,
					TolerateQueryError: tc.tolerate,
					BuildQuery: func(*GraphqlRequestData) (interface{}, map[string]interface{}, error) {
						return &struct{ Name string }{}, nil, nil
					},
					ResponseParser: func(interface{}) ([]json.RawMessage, errors.Error) {
						return []json.RawMessage{json.RawMessage(`{"name":"ok"}`)}, nil
					},
				},
			}
			called := false
			collector.fetchAsync(&GraphqlRequestData{}, func(interface{}) errors.Error { called = true; return nil })
			require.Equal(t, tc.wantSaved, db.saved)
			require.Equal(t, tc.wantHandlerCall, called)
			require.Equal(t, tc.wantHasError, collector.HasError())
		})
	}
}
