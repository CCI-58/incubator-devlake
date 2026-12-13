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

package jobsnapshot

import (
	"os"
	"testing"
	"time"

	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/impls/dalgorm"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
)

type publicationFixture struct {
	ID    int `gorm:"primaryKey"`
	Value string
}

func TestSnapshotMysqlRetainsCompleteAndRollsBackInterruptedPublication(t *testing.T) {
	dsn := os.Getenv("TEST_SOURCE_CONTROL_MYSQL_DSN")
	if dsn == "" {
		t.Skip("isolated MySQL not configured")
	}
	database, err := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	raw, err := database.DB()
	require.NoError(t, err)
	defer raw.Close()
	var name string
	require.NoError(t, database.Raw("SELECT DATABASE()").Scan(&name).Error)
	require.Equal(t, "lake_sourcecontrol_test", name, "refusing to modify non-test database")
	require.NoError(t, database.Migrator().DropTable(&Record{}, &publicationFixture{}))
	require.NoError(t, database.AutoMigrate(&Record{}, &publicationFixture{}))
	db := dalgorm.NewDalgorm(database)
	completeJob := job(1)
	completeJob.CheckRunID = 1001
	complete := Snapshot{Identity: fixture, State: Complete, ObservedAt: observed, Jobs: []Job{completeJob}}
	publish := func(tx dal.Transaction, s Snapshot) errors.Error {
		return tx.CreateOrUpdate(&publicationFixture{ID: 1, Value: s.ObservedAt.Format(time.RFC3339)})
	}
	require.Nil(t, Save(db, complete, 10, 20, publish))
	read := func() Record { var r Record; require.Nil(t, db.First(&r)); return r }
	original := read()
	absent := Snapshot{Identity: fixture, State: SourceUnavailable, ObservedAt: observed.Add(time.Hour)}
	require.Nil(t, Save(db, absent, 11, 21, func(dal.Transaction, Snapshot) errors.Error { t.Fatal("absence invoked publisher"); return nil }))
	missing := read()
	require.Equal(t, string(SourceUnavailable), missing.State)
	require.Equal(t, original.Jobs, missing.Jobs)
	require.Equal(t, original.CompleteAt, missing.CompleteAt)
	require.Equal(t, uint64(10), missing.CompletePipeline)
	// Simulate a fresh process by creating a new DAL wrapper; the saved value is durable.
	restarted := dalgorm.NewDalgorm(database)
	complete.ObservedAt = observed.Add(2 * time.Hour)
	require.NotNil(t, Save(restarted, complete, 12, 22, func(tx dal.Transaction, s Snapshot) errors.Error {
		if err := publish(tx, s); err != nil {
			return err
		}
		return errors.Default.New("interrupted before commit")
	}))
	require.Equal(t, missing, read())
	var published publicationFixture
	require.Nil(t, db.First(&published))
	require.Equal(t, observed.Format(time.RFC3339), published.Value)
	require.Nil(t, Save(restarted, complete, 12, 22, publish))
	require.Equal(t, string(Complete), read().State)
	require.Equal(t, uint64(12), read().CompletePipeline)
	// Late completion from an older pipeline may not replace the recovered state.
	require.NotNil(t, Save(restarted, absent, 11, 21, publish))
	require.Equal(t, string(Complete), read().State)
	// Renames retain the numeric key and previous successful payload.
	renamed := complete
	renamed.Identity.Repository = "new-owner/RENAMED"
	renamed.ObservedAt = observed.Add(3 * time.Hour)
	require.Nil(t, Save(restarted, renamed, 13, 23, publish))
	require.Equal(t, "new-owner/RENAMED", read().Repository)
	renamed.State, renamed.Jobs = SourceUnavailable, nil
	renamed.Identity.Repository = "NEW-OWNER/renamed"
	renamed.ObservedAt = observed.Add(4 * time.Hour)
	require.Nil(t, Save(restarted, renamed, 14, 24, nil))
	require.Equal(t, "NEW-OWNER/renamed", read().Repository)
	require.Equal(t, original.Jobs, read().Jobs)
	require.Equal(t, uint64(13), read().CompletePipeline)
	// No previous snapshot must stay unknown, never a certified empty result.
	absent.Identity.Run = 12
	require.Nil(t, Save(db, absent, 13, 23, nil))
	var neverComplete Record
	require.Nil(t, db.First(&neverComplete, dal.Where("run=?", 12)))
	require.Nil(t, neverComplete.CompleteAt)
	require.Empty(t, neverComplete.Jobs)
}
