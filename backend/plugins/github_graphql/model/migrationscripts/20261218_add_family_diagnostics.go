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

type addFamilyDiagnostics struct{}

var _ plugin.MigrationScript = (*addFamilyDiagnostics)(nil)

func (*addFamilyDiagnostics) Version() uint64 { return 20261218000000 }
func (*addFamilyDiagnostics) Name() string    { return "persist GitHub family fallback diagnostics" }
func (*addFamilyDiagnostics) Up(res context.BasicRes) errors.Error {
	return res.GetDal().AutoMigrate(&familyDiagnostic20261218{})
}

type familyDiagnostic20261218 struct {
	Task         uint64 `gorm:"primaryKey;autoIncrement:false"`
	Run          int64  `gorm:"primaryKey;autoIncrement:false"`
	Instance     string `gorm:"type:varchar(36)"`
	Request      string `gorm:"type:varchar(36);index"`
	Pipeline     uint64
	Connection   uint64
	RepositoryID int64
	Generation   uint64
	Attempt      int
	Trigger      string `gorm:"type:varchar(40)"`
	Outcome      string `gorm:"type:varchar(40)"`
	HTTPStatus   int
	ObservedAt   time.Time
	NextProbe    *time.Time
}

func (familyDiagnostic20261218) TableName() string { return "_tool_github_family_diagnostics" }
