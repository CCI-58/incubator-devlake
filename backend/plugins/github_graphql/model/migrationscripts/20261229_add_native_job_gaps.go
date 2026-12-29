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

package migrationscripts

import (
	"github.com/apache/incubator-devlake/core/context"
	"github.com/apache/incubator-devlake/core/errors"
	"time"
)

type addNativeJobGaps struct{}

func (*addNativeJobGaps) Version() uint64 { return 20261229000000 }
func (*addNativeJobGaps) Name() string    { return "persist native GitHub unavailable job suites" }
func (*addNativeJobGaps) Up(res context.BasicRes) errors.Error {
	return res.GetDal().AutoMigrate(&nativeJobGap20261229{})
}

type nativeJobGap20261229 struct {
	Connection   uint64 `gorm:"primaryKey;autoIncrement:false"`
	RepositoryID int    `gorm:"primaryKey;autoIncrement:false"`
	Suite        string `gorm:"primaryKey;type:varchar(255)"`
	Run          int64
	Task         uint64
	Pipeline     uint64
	Reason       string `gorm:"type:varchar(40)"`
	ObservedAt   time.Time
	ResolvedAt   *time.Time
}

func (nativeJobGap20261229) TableName() string { return "_tool_github_native_job_gaps" }
