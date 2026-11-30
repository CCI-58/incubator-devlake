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

type collectionObservation20261130 struct {
	FormatVersion      int
	ID                 string `gorm:"primaryKey;type:varchar(36)"`
	AttemptID          string `gorm:"type:varchar(36);index"`
	HelperID           string `gorm:"type:varchar(36);index"`
	PipelineID         uint64 `gorm:"index"`
	TaskID             uint64 `gorm:"index"`
	Plugin             string `gorm:"type:varchar(100)"`
	Subtask            string `gorm:"type:varchar(255)"`
	Event              string `gorm:"type:varchar(40)"`
	Stage              string `gorm:"type:varchar(20)"`
	RawTable           string `gorm:"type:varchar(255)"`
	ParamsHash         string `gorm:"type:varchar(64)"`
	ConfigHash         string `gorm:"type:varchar(64)"`
	RequestedSince     *time.Time
	CursorSince        *time.Time
	CursorUntil        *time.Time
	ManagerIncremental bool
	FullSync           bool
	RecordedAt         time.Time `gorm:"index"`
}

func (collectionObservation20261130) TableName() string {
	return "_devlake_cci_collection_observations"
}

type addCollectionObservations struct{}

func (*addCollectionObservations) Up(res context.BasicRes) errors.Error {
	return migrationhelper.AutoMigrateTables(res, new(collectionObservation20261130))
}
func (*addCollectionObservations) Version() uint64 { return 20261130000001 }
func (*addCollectionObservations) Name() string    { return "add immutable CCI collection observations" }
