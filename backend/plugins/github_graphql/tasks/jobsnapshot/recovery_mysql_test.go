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
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/githubfamilies"
	core "github.com/apache/incubator-devlake/core/models"
	"github.com/apache/incubator-devlake/core/models/common"
	"github.com/apache/incubator-devlake/impls/dalgorm"
	githubModels "github.com/apache/incubator-devlake/plugins/github/models"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	"os"
	"testing"
	"time"
)

func recoveryFixture(t *testing.T) (dal.Dal, *gorm.DB, Lease) {
	t.Helper()
	dsn := os.Getenv("TEST_SOURCE_CONTROL_MYSQL_DSN")
	if dsn == "" {
		t.Skip("isolated MySQL not configured")
	}
	dalgorm.Init("isolated-jobs-snapshot-test-secret")
	database, e := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	require.NoError(t, e)
	raw, e := database.DB()
	require.NoError(t, e)
	t.Cleanup(func() { _ = raw.Close() })
	var databaseName string
	require.NoError(t, database.Raw("SELECT DATABASE()").Scan(&databaseName).Error)
	require.Equal(t, "lake_sourcecontrol_test", databaseName)
	tables := []interface{}{&RecoveryRequest{}, &githubfamilies.Dependency{}, &githubfamilies.Observation{}, &FamilyProgress{}, &ReprobeBudget{}, &ReprobeRequestUsage{}, &ProbeScopeBudget{}, &FamilyDiagnostic{}, &Record{}, &ProbeTarget{}, &ScopeFence{}, &RESTCandidate{}, &RunWorkset{}, &RunWorkItem{}, &githubModels.GithubRun{}, &publicationFixture{}, &core.Task{}, &core.Pipeline{}, &githubModels.GithubConnection{}}
	require.NoError(t, database.Migrator().DropTable(tables...))
	require.NoError(t, database.AutoMigrate(tables...))
	for _, query := range []string{
		"DROP TABLE IF EXISTS _devlake_cci_source_control",
		"CREATE TABLE _devlake_cci_source_control(id BIGINT PRIMARY KEY,held BOOLEAN,blueprints TEXT)",
		"INSERT INTO _devlake_cci_source_control VALUES(1,false,'[]')",
		"DROP TABLE IF EXISTS _devlake_cci_collection_instance",
		"CREATE TABLE _devlake_cci_collection_instance(id BIGINT PRIMARY KEY,instance VARCHAR(36))",
		"INSERT INTO _devlake_cci_collection_instance VALUES(1,'11111111-1111-4111-8111-111111111111')",
		"DROP TABLE IF EXISTS _devlake_cci_collection_receipts",
		"CREATE TABLE _devlake_cci_collection_receipts(request VARCHAR(36) PRIMARY KEY,blueprint BIGINT,pipeline BIGINT,cancel_requested BOOLEAN)",
		"INSERT INTO _devlake_cci_collection_receipts VALUES('22222222-2222-4222-8222-222222222222',159,10,false)",
	} {
		require.NoError(t, database.Exec(query).Error)
	}
	t.Cleanup(func() {
		// These are isolated test fixtures, not the server's production schema.
		for _, table := range []string{"_devlake_cci_source_control", "_devlake_cci_collection_instance", "_devlake_cci_collection_receipts"} {
			require.NoError(t, database.Migrator().DropTable(table))
		}
	})
	db := dalgorm.NewDalgorm(database)
	connection := githubModels.GithubConnection{}
	connection.ID = 52
	connection.Token = "fixture-principal-a"
	require.Nil(t, db.Create(&connection))
	options := map[string]interface{}{"connectionId": 52, "githubId": 100, "cciJobSnapshotVersion": 1, "cciJobRecoveryVersion": 1}
	hash, e := OptionsHash(options)
	require.NoError(t, e)
	pipeline := core.Pipeline{Model: common.Model{ID: 10}, BlueprintId: 159, Status: core.TASK_RUNNING}
	task := core.Task{Model: common.Model{ID: 20}, PipelineId: 10, Plugin: "github_graphql", Status: core.TASK_RUNNING, Options: options}
	require.Nil(t, db.Create(&pipeline))
	require.Nil(t, db.Create(&task))
	lease := Lease{Instance: "11111111-1111-4111-8111-111111111111", Request: "22222222-2222-4222-8222-222222222222", Pipeline: 10, Task: 20, Connection: 52, RepositoryID: 100, OptionsHash: hash, Principal: PrincipalHash(connection.Endpoint, connection.Token)}

	owned, err := AcquireScope(context.Background(), db, lease)
	require.NoError(t, err)
	require.NoError(t, db.Create(&RunWorkset{Connection: 52, RepositoryID: 100, Task: 20, Request: owned.Request, Sealed: true, From: time.Now().UTC().Add(-24 * time.Hour), Until: time.Now().UTC()}))
	require.NoError(t, db.Create(&RunWorkItem{Connection: 52, RepositoryID: 100, RunID: fixture.Run, Listed: true, Selected: true}))
	require.NoError(t, QueueProbe(context.Background(), db, owned, fixture, time.Now().UTC().Add(-time.Minute)))
	return db, database, owned
}

func TestRecoveryMysqlBoundedAcrossRestartWindowsAndCancellation(t *testing.T) {
	db, database, lease := recoveryFixture(t)
	cursor := RecoveryProbeCursor{}
	var reason string
	for i := 0; i < 250; i++ {
		ok, err := ReserveRecoveryProbe(context.Background(), db, lease, fixture, 5000, &cursor, &reason)
		require.NoError(t, err)
		require.True(t, ok, "request %d: %s", i, reason)
	}
	ok, err := ReserveRecoveryProbe(context.Background(), db, lease, fixture, 5000, &cursor, &reason)
	require.NoError(t, err)
	require.False(t, ok)
	require.Equal(t, "CONNECTION_BUDGET", reason)
	require.NoError(t, database.Exec("UPDATE _tool_github_reprobe_budgets SET started_at=DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 2 HOUR)").Error)
	// A new DAL and resolver invocation use exactly the same child request IDs.
	db = dalgorm.NewDalgorm(database)
	cursor = RecoveryProbeCursor{}
	for i := 250; i < 400; i++ {
		ok, err = ReserveRecoveryProbe(context.Background(), db, lease, fixture, 5000, &cursor, &reason)
		require.NoError(t, err)
		require.True(t, ok, "request %d: %s", i, reason)
	}
	ok, err = ReserveRecoveryProbe(context.Background(), db, lease, fixture, 5000, &cursor, &reason)
	require.NoError(t, err)
	require.False(t, ok)
	require.Equal(t, "RECOVERY_EXHAUSTED", reason)
	var requests []RecoveryRequest
	require.NoError(t, db.All(&requests))
	require.Len(t, requests, 4)
	var usages []ReprobeRequestUsage
	require.NoError(t, db.All(&usages))
	require.Len(t, usages, 4)
	for _, usage := range usages {
		require.Equal(t, 100, usage.Used)
	}
	require.NoError(t, database.Exec("UPDATE _devlake_cci_collection_receipts SET cancel_requested=true").Error)
	_, err = ReserveRecoveryProbe(context.Background(), db, lease, fixture, 5000, &cursor, &reason)
	require.Error(t, err)
	require.NoError(t, database.Exec("UPDATE _devlake_cci_collection_receipts SET cancel_requested=false").Error)
	require.NoError(t, database.Exec("UPDATE _devlake_pipelines SET created_at=DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 25 HOUR)").Error)
	ok, err = ReserveRecoveryProbe(context.Background(), db, lease, fixture, 5000, &cursor, &reason)
	require.NoError(t, err)
	require.False(t, ok)
	require.Equal(t, "RECOVERY_EXPIRED", reason)
}

func TestRecoveryMysqlChildRequestKeepsFamilyTurnBetweenHTTPCalls(t *testing.T) {
	db, _, lease := recoveryFixture(t)
	ctx := context.Background()
	cursor := RecoveryProbeCursor{}
	var reason string
	for i := 0; i < 99; i++ {
		ok, err := ReserveRecoveryProbe(ctx, db, lease, fixture, 5000, &cursor, &reason)
		require.NoError(t, err)
		require.True(t, ok, reason)
	}
	other := fixture
	other.Run = 12
	require.NoError(t, db.Create(&RunWorkItem{Connection: lease.Connection, RepositoryID: lease.RepositoryID, RunID: other.Run, Listed: true, Selected: true}))
	require.NoError(t, QueueProbe(ctx, db, lease, other, time.Now().UTC().Add(-time.Minute)))
	// QueueProbe's argument sets eligibility, not FIFO priority. Make the
	// competing family explicitly older without depending on wall-clock timing.
	require.NoError(t, db.UpdateColumns(&ProbeTarget{}, []dal.DalSet{{ColumnName: "priority_at", Value: time.Now().UTC().Add(-time.Minute)}}, probeWhere(other)))

	// Finish the current request without interrupting the family's HTTP sequence.
	ok, err := ReserveRecoveryProbe(ctx, db, lease, fixture, 5000, &cursor, &reason)
	require.NoError(t, err)
	require.True(t, ok, reason)
	// Crossing the 100-call boundary must still give the older queued family a turn.
	ok, err = ReserveRecoveryProbe(ctx, db, lease, fixture, 5000, &cursor, &reason)
	require.NoError(t, err)
	require.False(t, ok)
	require.Equal(t, "QUEUE_WAIT", reason)

	otherCursor := RecoveryProbeCursor{}
	ok, err = ReserveRecoveryProbe(ctx, db, lease, other, 5000, &otherCursor, &reason)
	require.NoError(t, err)
	require.True(t, ok, reason)
	// The first child HTTP call moved other behind fixture in the durable queue.
	// Its next page/verification call must keep its turn, not replay the exhausted
	// root request and yield again. Otherwise only first calls consume all 300
	// child reservations while multi-call families never finish.
	ok, err = ReserveRecoveryProbe(ctx, db, lease, other, 5000, &otherCursor, &reason)
	require.NoError(t, err)
	require.True(t, ok, reason)
	// A new fetch does not inherit that in-memory turn and must rejoin the queue.
	restarted := RecoveryProbeCursor{}
	ok, err = ReserveRecoveryProbe(ctx, db, lease, other, 5000, &restarted, &reason)
	require.NoError(t, err)
	require.False(t, ok)
	require.Equal(t, "QUEUE_WAIT", reason)
	var usage ReprobeRequestUsage
	require.NoError(t, db.First(&usage, dal.Where("connection=? AND request=?", lease.Connection, lease.Request)))
	require.Equal(t, 100, usage.Used)
	var child RecoveryRequest
	require.NoError(t, db.First(&child, dal.Where("connection=? AND root=? AND ordinal=1", lease.Connection, lease.Request)))
	var childUsage ReprobeRequestUsage
	require.NoError(t, db.First(&childUsage, dal.Where("connection=? AND request=?", lease.Connection, child.Request)))
	require.Equal(t, 2, childUsage.Used)
}

func TestRecoveryMysqlProgressRequiresAtomicExactTaskPublication(t *testing.T) {
	db, _, lease := recoveryFixture(t)
	ctx := context.Background()
	pending, err := PendingFamilyCount(ctx, db, lease)
	require.NoError(t, err)
	require.EqualValues(t, 1, pending)
	snapshot := Snapshot{Identity: fixture, State: Complete, ObservedAt: time.Now().UTC(), Run: []byte(`{"id":11,"run_attempt":2}`), Jobs: []Job{}}
	_, err = SaveOwned(ctx, db, snapshot, lease, func(tx dal.Transaction, s Snapshot) errors.Error {
		if err := CompleteFamilyProgress(tx, lease, s.Identity); err != nil {
			return err
		}
		return errors.Default.New("interrupted publication")
	})
	require.Error(t, err)
	pending, err = PendingFamilyCount(ctx, db, lease)
	require.NoError(t, err)
	require.EqualValues(t, 1, pending)
	current, err := SaveOwned(ctx, db, snapshot, lease, func(tx dal.Transaction, s Snapshot) errors.Error {
		return CompleteFamilyProgress(tx, lease, s.Identity)
	})
	require.NoError(t, err)
	pending, err = PendingFamilyCount(ctx, db, current)
	require.NoError(t, err)
	require.Zero(t, pending)
	done, err := FamilyWasCompleted(ctx, db, current, fixture.Run)
	require.NoError(t, err)
	require.True(t, done)
	_, err = PendingFamilyCount(ctx, db, lease)
	require.Error(t, err, "stale generation cannot certify a result")
	// An old task's retained complete row is not the current task's completion.
	require.NoError(t, db.UpdateColumn(&Record{}, "complete_task", 19, dal.Where("connection=?", 52)))
	pending, err = PendingFamilyCount(ctx, db, current)
	require.NoError(t, err)
	require.EqualValues(t, 1, pending)
}

func TestRecoveryMysqlDependencyBoundsAreCurrentAndImmutable(t *testing.T) {
	db, database, lease := recoveryFixture(t)
	body := []byte(`{"id":11,"repository":{"id":100},"created_at":"2026-12-01T00:00:00Z","updated_at":"2026-12-02T12:00:00Z","status":"completed"}`)
	require.NoError(t, database.Model(&RunWorkItem{}).Where("run_id=11").Update("run_body", body).Error)
	// Identical old candidate metadata is deliberately NOT a current observation.
	require.NoError(t, db.Create(&RunWorkItem{Connection: lease.Connection, RepositoryID: lease.RepositoryID, RunID: 12, Selected: false, Listed: false, RunBody: body}))
	freeze := func() (*githubfamilies.RecoverySummary, errors.Error) {
		tx := db.Begin()
		defer tx.Rollback()
		summary := &githubfamilies.RecoverySummary{}
		if err := freezeDependencies(tx, lease, summary); err != nil {
			return nil, err
		}
		return summary, tx.Commit()
	}
	summary, err := freeze()
	require.NoError(t, err)
	require.Equal(t, int64(2), summary.DependencyCount)
	require.Len(t, summary.DependencyHash, 64)
	var rows []githubfamilies.Dependency
	require.NoError(t, db.All(&rows, dal.Where("task=?", lease.Task), dal.Orderby("run")))
	require.Equal(t, time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC).UnixMicro(), rows[0].ClosedMicros)
	require.Zero(t, rows[1].ClosedMicros)
	require.Zero(t, rows[1].CreatedMicros)
	require.False(t, rows[0].Complete)
	require.False(t, rows[1].Complete, "unselected historical runs remain unconfirmed dependencies, not certified empty history")
	again, err := freeze()
	require.NoError(t, err)
	require.Equal(t, summary, again)
	require.NoError(t, database.Model(&RunWorkItem{}).Where("run_id=12").Update("listed", true).Error)
	// Invalid identity in the old body still cannot manufacture current bounds.
	again, err = freeze()
	require.NoError(t, err)
	require.Equal(t, summary, again)
	require.NoError(t, database.Model(&RunWorkItem{}).Where("run_id=11").Update("listed", false).Error)
	_, err = freeze()
	require.Error(t, err)
	require.NoError(t, db.All(&rows, dal.Where("task=?", lease.Task), dal.Orderby("run")))
	require.Greater(t, rows[0].ClosedMicros, int64(0))
}

func TestRecoveryMysqlPendingSuiteCannotBlockEligibleLane(t *testing.T) {
	db, _, lease := recoveryFixture(t)
	require.NoError(t, SaveFamilyDiagnostic(context.Background(), db, lease, fixture, "SUITE_PENDING", "SUITE_PENDING", 0))
	next := fixture
	next.Run = 12
	require.NoError(t, db.Create(&RunWorkItem{Connection: lease.Connection, RepositoryID: lease.RepositoryID, RunID: 12, Listed: true, Selected: true}))
	require.NoError(t, QueueProbe(context.Background(), db, lease, next, time.Now().UTC().Add(-time.Minute)))
	require.NoError(t, SaveFamilyDiagnostic(context.Background(), db, lease, next, "PARENT_UPDATED", "QUEUE_WAIT", 0))
	candidates, err := RecoveryCandidates(context.Background(), db, lease)
	require.NoError(t, err)
	require.Len(t, candidates, 1)
	require.Equal(t, int64(12), candidates[0].RunID)
	cursor := RecoveryProbeCursor{}
	reason := ""
	allowed, err := ReserveRecoveryProbe(context.Background(), db, lease, next, 5000, &cursor, &reason)
	require.NoError(t, err)
	require.True(t, allowed, reason)
}

func TestRecoveryMysqlFrozenResumeKeepsOutcomeAndCancellationFence(t *testing.T) {
	db, database, lease := recoveryFixture(t)
	payload := githubfamilies.ObservationPayload{Task: lease.Task, Pipeline: lease.Pipeline, Request: lease.Request, Instance: lease.Instance, Generation: lease.Generation, OptionsHash: lease.OptionsHash, Unconfirmed: 1, Recovery: &githubfamilies.RecoverySummary{Version: 1}}
	raw, err := json.Marshal(payload)
	require.NoError(t, err)
	require.NoError(t, db.Create(&githubfamilies.Observation{Task: lease.Task, Payload: string(raw), Hash: fmt.Sprintf("%x", sha256.Sum256(raw)), RecordedAt: time.Now().UTC()}))
	count, frozen, e := FrozenRecoveryOutcome(context.Background(), db, lease)
	require.NoError(t, e)
	require.True(t, frozen)
	require.Equal(t, int64(1), count)
	require.NoError(t, database.Exec("UPDATE _devlake_cci_collection_receipts SET cancel_requested=true WHERE pipeline=?", lease.Pipeline).Error)
	_, _, e = FrozenRecoveryOutcome(context.Background(), db, lease)
	require.Error(t, e)
}

func TestRecoveryMysqlLargeWorksetKeepsAllThreeLanesMoving(t *testing.T) {
	db, database, lease := recoveryFixture(t)
	require.NoError(t, database.Where("1=1").Delete(&RunWorkItem{}).Error)
	require.NoError(t, database.Where("1=1").Delete(&ProbeTarget{}).Error)
	now := time.Now().UTC().Add(-time.Minute)
	items := make([]RunWorkItem, 0, 19890)
	targets := make([]ProbeTarget, 0, 19890)
	diagnostics := make([]FamilyDiagnostic, 0, 19890)
	for i := 0; i < 19890; i++ {
		run := int64(i + 100)
		listed := i < 18846
		attempt := fixture.Attempt
		if i >= 18846 && i < 19368 {
			attempt = 0
		}
		items = append(items, RunWorkItem{Connection: lease.Connection, RepositoryID: lease.RepositoryID, RunID: run, Selected: true, Listed: listed})
		targets = append(targets, ProbeTarget{Connection: lease.Connection, RepositoryID: lease.RepositoryID, Run: run, Attempt: attempt, Repository: fixture.Repository, PriorityAt: now, NextProbe: now})
		diagnostics = append(diagnostics, FamilyDiagnostic{Task: lease.Task, Run: run, Outcome: "QUEUE_WAIT", ObservedAt: now})
	}
	require.NoError(t, database.CreateInBatches(items, 200).Error)
	require.NoError(t, database.CreateInBatches(targets, 200).Error)
	require.NoError(t, database.CreateInBatches(diagnostics, 200).Error)
	pending, err := PendingFamilyCount(context.Background(), db, lease)
	require.NoError(t, err)
	require.EqualValues(t, 19890, pending)
	counts := [3]int{}
	for i := 0; i < 40; i++ {
		rows, err := RecoveryCandidates(context.Background(), db, lease)
		require.NoError(t, err)
		require.Len(t, rows, 3, "historical backlog must not hide any lane")
		lane := []int{0, 0, 1, 2}[i%4]
		id := fixture
		id.Run = rows[lane].RunID
		if lane == 1 {
			id.Attempt = 0
		}
		cursor, reason := RecoveryProbeCursor{}, ""
		allowed, err := ReserveRecoveryProbe(context.Background(), db, lease, id, 5000, &cursor, &reason)
		require.NoError(t, err)
		require.True(t, allowed, reason)
		counts[lane]++
		require.NoError(t, database.Where("run=?", id.Run).Delete(&ProbeTarget{}).Error)
	}
	require.Equal(t, [3]int{20, 10, 10}, counts)
	var budget ReprobeBudget
	require.NoError(t, db.First(&budget))
	require.Equal(t, 40, budget.Used, "workset size must not create extra HTTP reservations")
	pending, err = PendingFamilyCount(context.Background(), db, lease)
	require.NoError(t, err)
	require.EqualValues(t, 19890, pending, "scheduling is not publication")
}

func TestRecoveryMysqlLimitFinalizesTheWholeDeferredQueue(t *testing.T) {
	for _, expired := range []bool{false, true} {
		t.Run(fmt.Sprintf("expired=%v", expired), func(t *testing.T) {
			db, database, lease := recoveryFixture(t)
			now := time.Now().UTC()
			diagnostics := make([]FamilyDiagnostic, 0, 1189)
			for i := 0; i < 1189; i++ {
				diagnostics = append(diagnostics, FamilyDiagnostic{Task: lease.Task, Connection: lease.Connection, RepositoryID: lease.RepositoryID, Run: int64(i + 100), Outcome: "CONNECTION_BUDGET", ObservedAt: now})
			}
			require.NoError(t, database.CreateInBatches(diagnostics, 100).Error)
			require.NoError(t, db.Create(&FamilyDiagnostic{Task: lease.Task, Connection: lease.Connection, RepositoryID: lease.RepositoryID, Run: 9999, Outcome: "COMPLETE", ObservedAt: now}))
			for ordinal := 0; ordinal < 4; ordinal++ {
				request, err := bindRecoveryRequest(context.Background(), db, lease, ordinal)
				require.NoError(t, err)
				used := 100
				if ordinal == 3 {
					used = 99
				}
				require.NoError(t, db.Create(&ReprobeRequestUsage{Connection: lease.Connection, Request: request, Used: used}))
			}
			done, err := FinishRecoveryIfLimited(context.Background(), db, lease)
			require.NoError(t, err)
			require.False(t, done, "399 requests must not terminate recovery")
			expected := "RECOVERY_EXHAUSTED"
			if expired {
				require.NoError(t, database.Exec("UPDATE _devlake_pipelines SET created_at=DATE_SUB(UTC_TIMESTAMP(6),INTERVAL 25 HOUR) WHERE id=?", lease.Pipeline).Error)
				expected = "RECOVERY_EXPIRED"
			} else {
				require.NoError(t, database.Model(&ReprobeRequestUsage{}).Where("connection=?", lease.Connection).Update("used", 100).Error)
			}
			done, err = FinishRecoveryIfLimited(context.Background(), db, lease)
			require.NoError(t, err)
			require.True(t, done)
			var count int64
			require.NoError(t, database.Model(&FamilyDiagnostic{}).Where("outcome=?", expected).Count(&count).Error)
			require.EqualValues(t, 1189, count, "all deferred families must finish together")
			require.NoError(t, database.Model(&FamilyDiagnostic{}).Where("outcome='COMPLETE'").Count(&count).Error)
			require.EqualValues(t, 1, count, "confirmed data remains confirmed")
			done, err = FinishRecoveryIfLimited(context.Background(), dalgorm.NewDalgorm(database), lease)
			require.NoError(t, err)
			require.True(t, done, "restart must not reopen an exhausted queue")
			require.NoError(t, database.Exec("UPDATE _devlake_cci_collection_receipts SET cancel_requested=true").Error)
			_, err = FinishRecoveryIfLimited(context.Background(), db, lease)
			require.Error(t, err)
		})
	}
}
