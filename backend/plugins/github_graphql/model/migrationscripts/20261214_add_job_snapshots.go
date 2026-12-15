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

type addJobSnapshots struct{}

var _ plugin.MigrationScript = (*addJobSnapshots)(nil)

func (*addJobSnapshots) Version() uint64 { return 20261214090000 }
func (*addJobSnapshots) Name() string {
	return "add non-destructive GitHub job snapshots and reprobe budget"
}
func (*addJobSnapshots) Up(res context.BasicRes) errors.Error {
	for _, table := range []interface{}{&jobSnapshot20261214{}, &jobTaskObservation20261214{}, &jobScopeFence20261214{}, &jobRESTCandidate20261214{}, &jobProbeBudget20261214{}, &jobProbeUsage20261214{}, &jobRunWorkset20261214{}, &jobRunWorkItem20261214{}} {
		if err := res.GetDal().AutoMigrate(table); err != nil {
			return err
		}
	}
	return nil
}

// Frozen migration schema; future runtime model changes need a new migration.
type jobSnapshot20261214 struct {
	Principal        string `gorm:"type:varchar(64)"`
	FirstUnavailable *time.Time
	LastUnavailable  *time.Time
	UnavailableCount int
	LastRequest      string `gorm:"type:varchar(64)"`
	NextProbe        *time.Time
	Persistent       bool
	Generation       uint64
	RunBody          []byte `gorm:"type:longblob"`
	Connection       uint64 `gorm:"primaryKey;autoIncrement:false"`
	RepositoryID     int64  `gorm:"primaryKey;autoIncrement:false"`
	Run              int64  `gorm:"primaryKey;autoIncrement:false"`
	Attempt          int    `gorm:"primaryKey;autoIncrement:false"`
	Repository       string `gorm:"type:varchar(255)"`
	Suite            int64
	SuiteNode        string `gorm:"type:varchar(255)"`
	Pipeline         uint64
	Task             uint64
	State            string `gorm:"type:varchar(40)"`
	ObservedAt       time.Time
	CompleteAt       *time.Time
	CompletePipeline uint64
	CompleteTask     uint64
	Jobs             []byte `gorm:"type:longblob"`
}

func (jobSnapshot20261214) TableName() string { return "_tool_github_job_snapshots" }

// Frozen migration schema; future runtime model changes need a new migration.
type jobProbeBudget20261214 struct {
	Connection uint64 `gorm:"primaryKey;autoIncrement:false"`
	StartedAt  time.Time
	Used       int
	Allowance  int
}

func (jobProbeBudget20261214) TableName() string { return "_tool_github_reprobe_budgets" }

// Frozen migration schema; future runtime model changes need a new migration.
type jobProbeUsage20261214 struct {
	Connection uint64 `gorm:"primaryKey;autoIncrement:false"`
	Request    string `gorm:"primaryKey;type:varchar(64)"`
	Used       int
}

func (jobProbeUsage20261214) TableName() string { return "_tool_github_reprobe_request_usage" }

type jobScopeFence20261214 struct {
	Connection   uint64 `gorm:"primaryKey;autoIncrement:false"`
	RepositoryID int64  `gorm:"primaryKey;autoIncrement:false"`
	Instance     string `gorm:"type:varchar(36)"`
	Request      string `gorm:"type:varchar(36)"`
	Pipeline     uint64
	Task         uint64
	OptionsHash  string `gorm:"type:varchar(64)"`
	Principal    string `gorm:"type:varchar(64)"`
	Generation   uint64
}

func (jobScopeFence20261214) TableName() string { return "_tool_github_snapshot_scopes" }

type jobRESTCandidate20261214 struct {
	Connection   uint64 `gorm:"primaryKey;autoIncrement:false"`
	RepositoryID int64  `gorm:"primaryKey;autoIncrement:false"`
	Run          int64  `gorm:"primaryKey;autoIncrement:false"`
	Attempt      int
	OptionsHash  string `gorm:"type:varchar(64)"`
	Principal    string `gorm:"type:varchar(64)"`
	Payload      []byte `gorm:"type:longblob"`
}

func (jobRESTCandidate20261214) TableName() string { return "_tool_github_rest_candidates" }

type jobRunWorkset20261214 struct {
	Connection       uint64 `gorm:"primaryKey;autoIncrement:false"`
	RepositoryID     int64  `gorm:"primaryKey;autoIncrement:false"`
	Task             uint64
	Request          string `gorm:"type:varchar(36)"`
	From             time.Time
	Until            time.Time
	Sealed           bool
	Count            int64
	UnknownDateCount int64
	Digest           string `gorm:"type:varchar(64)"`
}

func (jobRunWorkset20261214) TableName() string { return "_tool_github_run_worksets" }

// jobRunWorkItem20261214 keeps the union of pre-existing runs, unfinished candidates and
// newly listed runs. Listed=false means unconfirmed by this enumeration, NOT
// deleted or outside a metric's lookback. RunBody may then be an older candidate.
// This stores at most one candidate body per run, not a payload per collection.
// Normal run/Jobs/domain data stays in place until fenced atomic publication.
type jobRunWorkItem20261214 struct {
	Connection         uint64 `gorm:"primaryKey;autoIncrement:false"`
	RepositoryID       int64  `gorm:"primaryKey;autoIncrement:false"`
	RunID              int64  `gorm:"primaryKey;autoIncrement:false"`
	Listed             bool
	Selected           bool
	CandidateCreatedAt *time.Time
	RunBody            []byte `gorm:"type:longblob"`
}

func (jobRunWorkItem20261214) TableName() string { return "_tool_github_run_work_items" }

type jobTaskObservation20261214 struct {
	Task         uint64 `gorm:"primaryKey;autoIncrement:false"`
	Instance     string `gorm:"type:varchar(36)"`
	Request      string `gorm:"type:varchar(36);index"`
	Pipeline     uint64
	Connection   uint64
	RepositoryID int64
	Generation   uint64
	Payload      string `gorm:"type:longtext"`
	Hash         string `gorm:"type:varchar(64)"`
	RecordedAt   time.Time
}

func (jobTaskObservation20261214) TableName() string { return "_tool_github_family_observations" }
