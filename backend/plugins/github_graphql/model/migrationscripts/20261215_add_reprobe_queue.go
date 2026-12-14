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

type addReprobeQueue struct{}

var _ plugin.MigrationScript = (*addReprobeQueue)(nil)

func (*addReprobeQueue) Version() uint64 { return 20261215090000 }
func (*addReprobeQueue) Name() string    { return "add durable fair GitHub reprobe queue" }
func (*addReprobeQueue) Up(res context.BasicRes) errors.Error {
	for _, table := range []interface{}{&jobProbeBudget20261215{}, &jobProbeTarget20261215{}, &jobProbeScopeBudget20261215{}} {
		if err := res.GetDal().AutoMigrate(table); err != nil {
			return err
		}
	}
	return nil
}

// Frozen migration schemas; runtime changes require a new migration.
type jobProbeTarget20261215 struct {
	Connection   uint64 `gorm:"primaryKey;autoIncrement:false"`
	RepositoryID int64  `gorm:"primaryKey;autoIncrement:false"`
	Run          int64  `gorm:"primaryKey;autoIncrement:false"`
	Attempt      int
	PriorityAt   time.Time `gorm:"index"`
	NextProbe    time.Time
}

func (jobProbeTarget20261215) TableName() string { return "_tool_github_reprobe_targets" }

type jobProbeScopeBudget20261215 struct {
	Connection   uint64 `gorm:"primaryKey;autoIncrement:false"`
	RepositoryID int64  `gorm:"primaryKey;autoIncrement:false"`
	StartedAt    time.Time
	Allowance    int
	Used         int
}

func (jobProbeScopeBudget20261215) TableName() string { return "_tool_github_reprobe_scope_budgets" }

type jobProbeBudget20261215 struct {
	CursorRepository int64
	Connection       uint64 `gorm:"primaryKey;autoIncrement:false"`
	StartedAt        time.Time
	Used             int
	Allowance        int
}

func (jobProbeBudget20261215) TableName() string { return "_tool_github_reprobe_budgets" }
