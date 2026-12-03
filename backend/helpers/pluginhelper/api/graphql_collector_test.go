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
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/log"
	"github.com/apache/incubator-devlake/core/plugin"
	"github.com/apache/incubator-devlake/impls/logruslog"
	"github.com/stretchr/testify/require"
	"net/http"
	"testing"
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
