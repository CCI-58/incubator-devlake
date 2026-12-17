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
	// Reproduce the database's actual rounding, not a Go-only approximation:
	// the old seed check rejected this first observation as "older" than itself.
	submillisecond := observed.Add(900 * time.Microsecond)
	seed := Record{Connection: fixture.Connection, RepositoryID: fixture.RepositoryID, Run: fixture.Run, Attempt: fixture.Attempt,
		Suite: fixture.Suite, SuiteNode: fixture.SuiteNode, ObservedAt: submillisecond}
	require.NoError(t, db.Create(&seed))
	var rounded Record
	require.NoError(t, db.First(&rounded))
	require.True(t, rounded.ObservedAt.After(submillisecond), "MySQL precision premise: input=%s stored=%s", submillisecond, rounded.ObservedAt)
	require.NoError(t, db.Delete(&Record{}, dal.Where("connection=? AND repository_id=? AND run=? AND attempt=?", fixture.Connection, fixture.RepositoryID, fixture.Run, fixture.Attempt)))
	completeJob := job(1)
	completeJob.CheckRunID = 1001
	complete := Snapshot{Identity: fixture, State: Complete, ObservedAt: observed.Add(900 * time.Microsecond), Jobs: []Job{completeJob}, generation: 17}
	publish := func(tx dal.Transaction, s Snapshot) errors.Error {
		return tx.CreateOrUpdate(&publicationFixture{ID: 1, Value: s.ObservedAt.Format(time.RFC3339)})
	}
	require.Nil(t, saveStorageFixture(db, complete, 10, 20, publish))
	read := func() Record { var r Record; require.Nil(t, db.First(&r)); return r }
	original := read()
	absent := Snapshot{Identity: fixture, State: SourceUnavailable, ObservedAt: observed.Add(time.Hour), generation: 18}
	require.Nil(t, saveStorageFixture(db, absent, 11, 21, func(dal.Transaction, Snapshot) errors.Error { t.Fatal("absence invoked publisher"); return nil }))
	require.NoError(t, database.Model(&Record{}).Where("run=?", fixture.Run).Updates(map[string]interface{}{"persistent": true, "unavailable_count": 3, "last_request": "old-request"}).Error)
	missing := read()
	require.Equal(t, string(SourceUnavailable), missing.State)
	require.Equal(t, original.Jobs, missing.Jobs)
	require.EqualValues(t, 17, missing.Generation, "absence retains the complete publication generation")
	require.Equal(t, original.CompleteAt, missing.CompleteAt)
	require.Equal(t, uint64(10), missing.CompletePipeline)
	// Simulate a fresh process by creating a new DAL wrapper; the saved value is durable.
	restarted := dalgorm.NewDalgorm(database)
	complete.ObservedAt = observed.Add(2 * time.Hour)
	require.NotNil(t, saveStorageFixture(restarted, complete, 12, 22, func(tx dal.Transaction, s Snapshot) errors.Error {
		if err := publish(tx, s); err != nil {
			return err
		}
		return errors.Default.New("interrupted before commit")
	}))
	require.Equal(t, missing, read())
	var published publicationFixture
	require.Nil(t, db.First(&published))
	require.Equal(t, observed.Format(time.RFC3339), published.Value)
	require.Nil(t, saveStorageFixture(restarted, complete, 12, 22, publish))
	require.Equal(t, string(Complete), read().State)
	require.Equal(t, uint64(12), read().CompletePipeline)
	require.Equal(t, GapSchedule{}, read().GapSchedule, "complete recovery must persist false, zero and null schedule fields")
	// Late completion from an older pipeline may not replace the recovered state.
	require.NotNil(t, saveStorageFixture(restarted, absent, 11, 21, publish))
	require.Equal(t, string(Complete), read().State)
	// Renames retain the numeric key and previous successful payload.
	renamed := complete
	renamed.Identity.Repository = "new-owner/RENAMED"
	renamed.ObservedAt = observed.Add(3 * time.Hour)
	require.Nil(t, saveStorageFixture(restarted, renamed, 13, 23, publish))
	require.Equal(t, "new-owner/RENAMED", read().Repository)
	renamed.State, renamed.Jobs = SourceUnavailable, nil
	renamed.Identity.Repository = "NEW-OWNER/renamed"
	renamed.ObservedAt = observed.Add(4 * time.Hour)
	require.Nil(t, saveStorageFixture(restarted, renamed, 14, 24, nil))
	require.Equal(t, "NEW-OWNER/renamed", read().Repository)
	require.Equal(t, original.Jobs, read().Jobs)
	require.Equal(t, uint64(13), read().CompletePipeline)
	// No previous snapshot must stay unknown, never a certified empty result.
	absent.Identity.Run = 12
	require.Nil(t, saveStorageFixture(db, absent, 13, 23, nil))
	var neverComplete Record
	require.Nil(t, db.First(&neverComplete, dal.Where("run=?", 12)))
	require.Nil(t, neverComplete.CompleteAt)
	require.Zero(t, neverComplete.Generation)
	require.Empty(t, neverComplete.Jobs)
}

func TestReprobeBudgetMysqlSharedAcrossRestartsAndRequests(t *testing.T) {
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
	require.Equal(t, "lake_sourcecontrol_test", name)
	require.NoError(t, database.Migrator().DropTable(&ReprobeBudget{}, &ReprobeRequestUsage{}))
	require.NoError(t, database.AutoMigrate(&ReprobeBudget{}, &ReprobeRequestUsage{}))
	db := dalgorm.NewDalgorm(database)
	for i := 0; i < 100; i++ {
		ok, err := ReserveProbe(db, 52, "request-a", 5000)
		require.Nil(t, err)
		require.True(t, ok)
	}
	// A new DAL models restart. The same durable request has no fresh allowance.
	restarted := dalgorm.NewDalgorm(database)
	var reason string
	ok, e := reserveProbeReason(restarted, 52, "request-a", 5000, nil, nil, &reason)
	require.Equal(t, "REQUEST_BUDGET", reason)
	require.Nil(t, e)
	require.False(t, ok)
	for i := 0; i < 100; i++ {
		ok, e = ReserveProbe(restarted, 52, "request-b", 5000)
		require.Nil(t, e)
		require.True(t, ok)
	}
	for i := 0; i < 50; i++ {
		ok, e = ReserveProbe(restarted, 52, "request-c", 5000)
		require.Nil(t, e)
		require.True(t, ok)
	}
	ok, e = reserveProbeReason(restarted, 52, "request-c", 5000, nil, nil, &reason)
	require.Equal(t, "CONNECTION_BUDGET", reason)
	require.Nil(t, e)
	require.False(t, ok, "shared 5 percent limit exceeded")
	ok, e = ReserveProbe(restarted, 52, "ui-recheck", 10000)
	require.Nil(t, e)
	require.False(t, ok, "UI retry or limit increase must not reset the window")
	ok, e = ReserveProbe(restarted, 53, "request-independent", 5000)
	require.Nil(t, e)
	require.True(t, ok, "unrelated connection must retain its budget")
	require.NoError(t, database.Exec("UPDATE _tool_github_reprobe_budgets SET started_at=DATE_SUB(UTC_TIMESTAMP(6), INTERVAL 2 HOUR) WHERE connection=52").Error)
	ok, e = ReserveProbe(restarted, 52, "request-c", 5000)
	require.Nil(t, e)
	require.True(t, ok)
	ok, e = ReserveProbe(restarted, 52, "request-a", 5000)
	require.Nil(t, e)
	require.False(t, ok, "hour rollover must not reset collection limit")
}

func saveStorageFixture(db dal.Dal, snapshot Snapshot, pipeline, task uint64, publish Publish) errors.Error {
	return save(db, snapshot, pipeline, task, publish, nil, nil)
}

// Recreating the DAL/request cannot change a fixed window allocation or FIFO.
func TestReprobeQueueMysqlFairAcrossScopesAndRestart(t *testing.T) {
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
	require.Equal(t, "lake_sourcecontrol_test", name)
	tables := []interface{}{&ReprobeBudget{}, &ReprobeRequestUsage{}, &ProbeTarget{}, &ProbeScopeBudget{}}
	require.NoError(t, database.Migrator().DropTable(tables...))
	require.NoError(t, database.AutoMigrate(tables...))
	db := dalgorm.NewDalgorm(database)
	before := time.Now().UTC().Add(-time.Hour)
	for _, target := range []ProbeTarget{
		// Even after its delay elapsed, a confirmed unknown identity cannot
		// occupy the head again in the same long-running collection.
		{Connection: 52, RepositoryID: 100, Run: 10, Attempt: 0, PriorityAt: before.Add(-time.Hour), NextProbe: before, Missing: GapSchedule{LastRequest: "one"}},
		{Connection: 52, RepositoryID: 100, Run: 11, Attempt: 1, PriorityAt: before, NextProbe: before},
		{Connection: 52, RepositoryID: 100, Run: 12, Attempt: 1, PriorityAt: before.Add(time.Second), NextProbe: before},
		{Connection: 52, RepositoryID: 101, Run: 13, Attempt: 1, PriorityAt: before, NextProbe: before},
	} {
		require.Nil(t, db.Create(&target))
	}
	a := fixture
	a.Attempt = 1
	a.Run = 12
	started := false
	var reason string
	ok, e := reserveProbeReason(db, 52, "one", 320, &a, &started, &reason)
	require.Equal(t, "QUEUE_WAIT", reason)
	require.Nil(t, e)
	require.False(t, ok, "later run cannot jump FIFO")
	var window ReprobeBudget
	require.Nil(t, db.First(&window))
	require.Equal(t, 16, window.Allowance, "refused first caller still freezes allocation")
	a.Run = 11
	for i := 0; i < 8; i++ {
		ok, e = reserveProbe(db, 52, "one", 320, &a, &started)
		require.Nil(t, e)
		require.True(t, ok)
	}
	ok, e = reserveProbeReason(db, 52, "one", 320, &a, &started, &reason)
	require.Equal(t, "SCOPE_BUDGET", reason)
	require.Nil(t, e)
	require.False(t, ok, "busy repository cannot spend the other's slice")
	b := a
	b.RepositoryID = 101
	b.Run = 13
	started = false
	restarted := dalgorm.NewDalgorm(database)
	for i := 0; i < 8; i++ {
		ok, e = reserveProbe(restarted, 52, "two", 320, &b, &started)
		require.Nil(t, e)
		require.True(t, ok)
	}
	started = false
	a.Run = 12
	ok, e = reserveProbe(restarted, 52, "ui-click", 640, &a, &started)
	require.Nil(t, e)
	require.False(t, ok, "new request and increased limit do not reset quota")
	require.NoError(t, database.Exec("UPDATE _tool_github_reprobe_budgets SET started_at=DATE_SUB(UTC_TIMESTAMP(6), INTERVAL 2 HOUR)").Error)
	ok, e = reserveProbe(restarted, 52, "next", 320, &a, &started)
	require.Nil(t, e)
	require.False(t, ok, "a new request must respect the expired identity target's older priority")
	require.NoError(t, db.First(&window))
	require.Zero(t, window.Used, "rollover must persist zero usage even when the first target is refused")
	identity := a
	identity.Run, identity.Attempt = 10, 0
	identityStarted := false
	ok, e = reserveProbe(restarted, 52, "next", 320, &identity, &identityStarted)
	require.Nil(t, e)
	require.True(t, ok, "the expired identity target is eligible again in a different request")
	require.False(t, started, "a refused target has not started consuming its turn")
	ok, e = reserveProbe(restarted, 52, "next", 320, &a, &started)
	require.Nil(t, e)
	require.True(t, ok, "after the older target rotates, the unserved target becomes the FIFO head")
}
