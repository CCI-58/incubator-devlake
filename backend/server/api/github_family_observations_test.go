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
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/apache/incubator-devlake/helpers/sourcecontrol"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestSourceControlGithubObservationReadGuards(t *testing.T) {
	gin.SetMode(gin.TestMode)
	key := strings.Repeat("s", 32)
	for _, tc := range []struct {
		name, apiKey, controlKey, query string
		ready                           bool
		status                          int
	}{
		{"api-auth", "", key, "", true, 401},
		{"control-auth", "Bearer api-key", "", "", true, 403},
		{"not-ready", "Bearer api-key", key, "", false, 503},
		{"negative-cursor", "Bearer api-key", key, "?afterTask=-1", true, 400},
		{"overflow-cursor", "Bearer api-key", key, "?afterTask=18446744073709551616", true, 400},
		{"invalid-identity", "Bearer api-key", key, "?instance=invalid", true, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router := gin.New()
			router.Use(func(c *gin.Context) {
				if c.GetHeader("Authorization") != "Bearer api-key" {
					c.AbortWithStatus(401)
					return
				}
				c.Next()
			})
			// Register together with existing receipt routes to detect path conflicts.
			registerCollectionReceipts(router, sourcecontrol.New(&apiControlStore{}, key), func() bool { return tc.ready })
			req := httptest.NewRequest("GET", "/cci/collection-requests/invalid/github-observations"+tc.query, nil)
			req.Header.Set("Authorization", tc.apiKey)
			req.Header.Set(controlKeyHeader, tc.controlKey)
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, req)
			require.Equal(t, tc.status, recorder.Code)
		})
	}
}
