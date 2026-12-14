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
	"net/http"
	"strconv"

	"github.com/apache/incubator-devlake/helpers/sourcecontrol"
	"github.com/apache/incubator-devlake/server/services"
	"github.com/gin-gonic/gin"
)

func registerGithubFamilyObservations(router *gin.Engine, control *sourcecontrol.Control, ready func() bool) {
	router.GET("/cci/collection-requests/:request/github-observations", func(ctx *gin.Context) {
		if control == nil || !control.Authorized(ctx.GetHeader(controlKeyHeader)) {
			ctx.AbortWithStatus(http.StatusForbidden)
			return
		}
		if !ready() {
			ctx.AbortWithStatus(http.StatusServiceUnavailable)
			return
		}
		after := uint64(0)
		if raw := ctx.Query("afterTask"); raw != "" {
			var err error
			after, err = strconv.ParseUint(raw, 10, 64)
			if err != nil {
				ctx.AbortWithStatus(http.StatusBadRequest)
				return
			}
		}
		page, err := services.ReadGithubFamilyObservations(ctx.Query("instance"), ctx.Param("request"), after)
		if err != nil {
			status := err.GetType().GetHttpCode()
			if status < 400 || status >= 500 {
				status = http.StatusServiceUnavailable
			}
			ctx.AbortWithStatusJSON(status, gin.H{"message": "GitHub collection observations are unconfirmed"})
			return
		}
		ctx.JSON(http.StatusOK, page)
	})
}
