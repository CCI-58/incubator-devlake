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

type addIdentityGap struct{}

var _ plugin.MigrationScript = (*addIdentityGap)(nil)

func (*addIdentityGap) Version() uint64 { return 20261215110000 }
func (*addIdentityGap) Name() string {
	return "persist unresolved GitHub run identity retry history"
}
func (*addIdentityGap) Up(res context.BasicRes) errors.Error {
	return res.GetDal().AutoMigrate(&jobIdentityGap20261215{})
}

// Frozen additive projection; existing scheduling fields are not altered.
type jobIdentityGap20261215 struct {
	Connection              uint64 `gorm:"primaryKey;autoIncrement:false"`
	RepositoryID            int64  `gorm:"primaryKey;autoIncrement:false"`
	Run                     int64  `gorm:"primaryKey;autoIncrement:false"`
	Repository              string `gorm:"type:varchar(255)"`
	MissingPrincipal        string `gorm:"type:varchar(64)"`
	MissingFirstUnavailable *time.Time
	MissingLastUnavailable  *time.Time
	MissingUnavailableCount int
	MissingLastRequest      string `gorm:"type:varchar(64)"`
	MissingNextProbe        *time.Time
	MissingPersistent       bool
}

func (jobIdentityGap20261215) TableName() string { return "_tool_github_reprobe_targets" }
