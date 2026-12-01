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
	"github.com/apache/incubator-devlake/helpers/migrationhelper"
	"time"
)

type periodRequest20261201 struct {
	RequestID    string    `gorm:"primaryKey;type:varchar(36)"`
	Instance     string    `gorm:"type:varchar(36);not null"`
	Revision     string    `gorm:"type:varchar(36);not null"`
	BlueprintID  uint64    `gorm:"not null;index"`
	ConnectionID uint64    `gorm:"not null"`
	BoardID      uint64    `gorm:"not null"`
	From         time.Time `gorm:"not null"`
	Until        time.Time `gorm:"not null"`
	PipelineID   uint64    `gorm:"not null;index"`
	CreatedAt    time.Time `gorm:"not null"`
}

func (periodRequest20261201) TableName() string { return "_devlake_cci_period_requests" }

type periodSnapshot20261201 struct {
	RequestID   string    `gorm:"primaryKey;type:varchar(36)"`
	EvidenceID  string    `gorm:"type:varchar(36);uniqueIndex;not null"`
	PipelineID  uint64    `gorm:"not null;index"`
	TaskID      uint64    `gorm:"not null"`
	Contract    string    `gorm:"type:varchar(100);not null"`
	ConfigHash  string    `gorm:"type:varchar(64);not null"`
	SourceHash  string    `gorm:"type:varchar(64);not null"`
	PayloadHash string    `gorm:"type:varchar(64);not null"`
	Payload     string    `gorm:"type:text;not null"`
	CreatedAt   time.Time `gorm:"not null"`
}

func (periodSnapshot20261201) TableName() string { return "_devlake_cci_period_snapshots" }

type addPeriodCoverage struct{}

func (*addPeriodCoverage) Up(res context.BasicRes) errors.Error {
	if err := migrationhelper.AutoMigrateTables(res, new(periodRequest20261201), new(periodSnapshot20261201)); err != nil {
		return err
	}
	// PostgreSQL TEXT is unbounded; MySQL TEXT is only 64KiB.
	if res.GetDal().Dialect() == "mysql" {
		return res.GetDal().Exec("ALTER TABLE _devlake_cci_period_snapshots MODIFY COLUMN payload LONGTEXT NOT NULL")
	}
	return nil
}
func (*addPeriodCoverage) Version() uint64 { return 20261201000001 }
func (*addPeriodCoverage) Name() string    { return "add immutable Jira period requests and snapshots" }
