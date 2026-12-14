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
)

type addReprobeListing struct{}

var _ plugin.MigrationScript = (*addReprobeListing)(nil)

func (*addReprobeListing) Version() uint64 { return 20261215100000 }
func (*addReprobeListing) Name() string {
	return "track GitHub target reappearance without resetting quota"
}
func (*addReprobeListing) Up(res context.BasicRes) errors.Error {
	return res.GetDal().AutoMigrate(&jobProbeListing20261215{})
}

// Frozen additive projection; existing scheduling fields are not altered.
type jobProbeListing20261215 struct {
	Connection   uint64 `gorm:"primaryKey;autoIncrement:false"`
	RepositoryID int64  `gorm:"primaryKey;autoIncrement:false"`
	Run          int64  `gorm:"primaryKey;autoIncrement:false"`
	LastListed   *bool
}

func (jobProbeListing20261215) TableName() string { return "_tool_github_reprobe_targets" }
