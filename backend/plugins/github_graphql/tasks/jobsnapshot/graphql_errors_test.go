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
	"encoding/json"
	"github.com/apache/incubator-devlake/helpers/pluginhelper/api"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestTypedGraphqlErrorsAffectOnlyTheBoundSuite(t *testing.T) {
	var details []api.GraphqlDataError
	require.NoError(t, json.Unmarshal([]byte(`[ {"type":"NOT_FOUND","message":"opaque","path":["node__2"]}, {"type":"FORBIDDEN","path":["node__4","checkRuns","nodes",0]} ]`), &details))
	affected, err := AffectedSuites(details, 10, true)
	require.NoError(t, err)
	require.Equal(t, map[int]bool{2: true, 4: true}, affected)
}

func TestUnclassifiedGraphqlErrorsNeverBecomeTargetGaps(t *testing.T) {
	for _, body := range []string{
		`{"message":"Resource not accessible","path":["node__1"]}`,
		`{"type":"INTERNAL","path":["node__1"]}`,
		`{"type":"FORBIDDEN","path":["rateLimit"]}`,
		`{"type":"NOT_FOUND"}`,
		`{"type":"NOT_FOUND","path":["node__-1"]}`,
		`{"type":"NOT_FOUND","path":["node__11"]}`,
		`{"type":"NOT_FOUND","path":["node__1","workflowRun"]}`,
		`{"type":"NOT_FOUND","path":["node__1","checkRuns","pageInfo"]}`,
		`{"type":"NOT_FOUND","path":["node__1","checkRuns","nodes",-1]}`,
		`{"type":"NOT_FOUND","extensions":{"code":"INTERNAL"},"path":["node__1"]}`,
	} {
		var detail api.GraphqlDataError
		require.NoError(t, json.Unmarshal([]byte(body), &detail))
		_, err := AffectedSuites([]api.GraphqlDataError{detail}, 10, true)
		require.Error(t, err, body)
	}
}
