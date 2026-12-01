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

// Package collectionjournal records immutable execution observations. It does not
// assert API pagination completeness, domain-event coverage, or snapshot consistency.
package api

import (
	"github.com/apache/incubator-devlake/core/periodcoverage"
	"github.com/apache/incubator-devlake/helpers/sourcecontrol"
	"github.com/apache/incubator-devlake/server/services"
	"github.com/gin-gonic/gin"
	"net/http"
)

func registerPeriodRequests(router *gin.Engine, control *sourcecontrol.Control, ready func() bool) {
	authorized := func(c *gin.Context) bool {
		if control == nil || !control.Authorized(c.GetHeader(controlKeyHeader)) {
			c.AbortWithStatus(http.StatusForbidden)
			return false
		}
		if !ready() {
			c.AbortWithStatus(http.StatusServiceUnavailable)
			return false
		}
		return true
	}
	router.GET("/cci/period-requests/capabilities", func(c *gin.Context) {
		if !authorized(c) {
			return
		}
		id, err := services.CollectionInstanceID()
		if err != nil {
			c.AbortWithStatus(http.StatusServiceUnavailable)
			return
		}
		contracts := []string{}
		if services.JiraPeriodEnabled() {
			contracts = append(contracts, periodcoverage.Contract)
		}
		c.JSON(http.StatusOK, gin.H{"protocol": periodcoverage.Protocol, "instance": id, "contracts": contracts})
	})
	router.POST("/cci/period-requests/:request/:action", func(c *gin.Context) {
		if !authorized(c) {
			return
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 4096)
		var request periodcoverage.Request
		if c.ShouldBindJSON(&request) != nil || request.ID != c.Param("request") {
			c.AbortWithStatus(http.StatusBadRequest)
			return
		}
		receipt, err := services.PeriodRequest(request, c.Param("action"))
		if err != nil {
			status := err.GetType().GetHttpCode()
			if status < 400 || status >= 500 {
				status = http.StatusServiceUnavailable
			}
			c.AbortWithStatusJSON(status, gin.H{"message": "period request unconfirmed"})
			return
		}
		c.JSON(http.StatusOK, receipt)
	})
}
