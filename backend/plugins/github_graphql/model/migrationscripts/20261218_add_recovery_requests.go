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
	"github.com/apache/incubator-devlake/core/plugin"
	"time"
)

type addRecoveryRequests struct{}

var _ plugin.MigrationScript = (*addRecoveryRequests)(nil)

func (*addRecoveryRequests) Version() uint64 { return 20261218120000 }
func (*addRecoveryRequests) Name() string {
	return "bound GitHub recovery requests to their collection"
}
func (*addRecoveryRequests) Up(res context.BasicRes) errors.Error {
	for _, table := range []interface{}{&recoveryRequest20261218{}, &familyProgress20261218{}, &recoveryDependency20261218{}} {
		if err := res.GetDal().AutoMigrate(table); err != nil {
			return err
		}
	}
	return nil
}

type recoveryRequest20261218 struct {
	Connection uint64 `gorm:"primaryKey;autoIncrement:false"`
	Root       string `gorm:"primaryKey;type:varchar(36)"`
	Ordinal    int    `gorm:"primaryKey;autoIncrement:false"`
	Request    string `gorm:"type:varchar(36);uniqueIndex"`
	Instance   string `gorm:"type:varchar(36)"`
	Pipeline   uint64
	Deadline   time.Time
}

func (recoveryRequest20261218) TableName() string { return "_tool_github_recovery_requests" }

type familyProgress20261218 struct {
	Task         uint64 `gorm:"primaryKey;autoIncrement:false"`
	Run          int64  `gorm:"primaryKey;autoIncrement:false"`
	Connection   uint64
	RepositoryID int64
	Attempt      int
	Generation   uint64
}

func (familyProgress20261218) TableName() string { return "_tool_github_family_progress" }

type recoveryDependency20261218 struct {
	Task          uint64 `gorm:"primaryKey;autoIncrement:false"`
	Run           int64  `gorm:"primaryKey;autoIncrement:false"`
	Complete      bool
	Generation    uint64
	CreatedMicros int64
	ClosedMicros  int64
}

func (recoveryDependency20261218) TableName() string { return "_tool_github_recovery_dependencies" }
