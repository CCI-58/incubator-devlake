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
	allowed := func(ctx *gin.Context) bool {
		if control == nil || !control.Authorized(ctx.GetHeader(controlKeyHeader)) {
			ctx.AbortWithStatus(http.StatusForbidden)
			return false
		}
		if !ready() {
			ctx.AbortWithStatus(http.StatusServiceUnavailable)
			return false
		}
		return true
	}
	router.GET("/cci/collection-requests/:request/github-gaps", func(ctx *gin.Context) {
		if !allowed(ctx) {
			return
		}
		parse := func(key string) (uint64, error) {
			raw := ctx.DefaultQuery(key, "0")
			return strconv.ParseUint(raw, 10, 63)
		}
		task, e1 := parse("task")
		run, e2 := parse("afterRun")
		attempt, e3 := parse("afterAttempt")
		if e1 != nil || e2 != nil || e3 != nil || attempt > 2147483647 {
			ctx.AbortWithStatus(http.StatusBadRequest)
			return
		}
		page, err := services.ReadGithubFamilyGaps(ctx.Query("instance"), ctx.Param("request"), task, int64(run), int(attempt))
		if err != nil {
			status := err.GetType().GetHttpCode()
			if status < 400 || status >= 500 {
				status = http.StatusServiceUnavailable
			}
			ctx.AbortWithStatus(status)
			return
		}
		ctx.JSON(http.StatusOK, page)
	})
	router.POST("/cci/collection-requests/:request/github-recheck", func(ctx *gin.Context) {
		if !allowed(ctx) {
			return
		}
		var body struct {
			Instance string `json:"instance"`
			Task     uint64 `json:"task"`
			Run      int64  `json:"run"`
			Attempt  *int   `json:"attempt"`
		}
		ctx.Request.Body = http.MaxBytesReader(ctx.Writer, ctx.Request.Body, 1024)
		if ctx.ShouldBindJSON(&body) != nil || body.Attempt == nil {
			ctx.AbortWithStatus(http.StatusBadRequest)
			return
		}
		if err := services.RecheckGithubFamilyGap(body.Instance, ctx.Param("request"), body.Task, body.Run, *body.Attempt); err != nil {
			status := err.GetType().GetHttpCode()
			if status < 400 || status >= 500 {
				status = http.StatusServiceUnavailable
			}
			ctx.AbortWithStatus(status)
			return
		}
		ctx.Status(http.StatusNoContent)
	})

}
