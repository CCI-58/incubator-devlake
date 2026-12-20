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
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	core "github.com/apache/incubator-devlake/core/models"
	"github.com/apache/incubator-devlake/core/models/common"
	"github.com/apache/incubator-devlake/impls/dalgorm"
	githubModels "github.com/apache/incubator-devlake/plugins/github/models"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
)

func TestOwnedSnapshotMysqlRejectsStaleCancelledAndChangedCredential(t *testing.T) {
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
	tables := []interface{}{&FamilyDiagnostic{}, &Record{}, &ProbeTarget{}, &ScopeFence{}, &RESTCandidate{}, &RunWorkset{}, &RunWorkItem{}, &githubModels.GithubRun{}, &publicationFixture{}, &core.Task{}, &core.Pipeline{}, &githubModels.GithubConnection{}}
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
	options := map[string]interface{}{"connectionId": 52, "githubId": 100}
	hash, e := OptionsHash(options)
	require.NoError(t, e)
	pipeline := core.Pipeline{Model: common.Model{ID: 10}, BlueprintId: 159, Status: core.TASK_RUNNING}
	task := core.Task{Model: common.Model{ID: 20}, PipelineId: 10, Plugin: "github_graphql", Status: core.TASK_RUNNING, Options: options}
	require.Nil(t, db.Create(&pipeline))
	require.Nil(t, db.Create(&task))
	lease := Lease{Instance: "11111111-1111-4111-8111-111111111111", Request: "22222222-2222-4222-8222-222222222222", Pipeline: 10, Task: 20, Connection: 52, RepositoryID: 100, OptionsHash: hash, Principal: PrincipalHash(connection.Endpoint, connection.Token)}
	require.NoError(t, database.Exec("DELETE FROM _devlake_cci_collection_receipts").Error)
	_, receiptErr := AcquireScope(context.Background(), db, lease)
	require.NotNil(t, receiptErr, "native cron/UI pipelines cannot acquire a CCI receipt lease")
	scopeCount, countErr := db.Count(dal.From(&ScopeFence{}))
	require.Nil(t, countErr)
	require.Zero(t, scopeCount, "missing receipt must fail before scope/data mutations")
	require.NoError(t, database.Exec("INSERT INTO _devlake_cci_collection_receipts VALUES('22222222-2222-4222-8222-222222222222',159,10,false)").Error)
	owned, err := AcquireScope(context.Background(), db, lease)
	require.Nil(t, err)
	require.Nil(t, QueueProbe(context.Background(), db, owned, fixture, observed.Add(7*24*time.Hour)))
	require.Nil(t, SaveFamilyDiagnostic(context.Background(), db, owned, fixture, "PARENT_UPDATED", "BACKOFF", 404))
	var diagnostic FamilyDiagnostic
	diagnostic = FamilyDiagnostic{}
	require.NoError(t, db.First(&diagnostic))
	require.Equal(t, "BACKOFF", diagnostic.Outcome)
	require.Equal(t, 404, diagnostic.HTTPStatus)
	require.NotNil(t, diagnostic.NextProbe)
	require.Nil(t, CompleteProbe(context.Background(), db, owned, fixture))
	require.Nil(t, SaveFamilyDiagnostic(context.Background(), db, owned, fixture, "PARENT_UPDATED", "COMPLETE", 0))
	diagnostic = FamilyDiagnostic{}
	require.NoError(t, db.First(&diagnostic))
	require.Zero(t, diagnostic.HTTPStatus)
	require.Nil(t, diagnostic.NextProbe)
	require.NotNil(t, SaveFamilyDiagnostic(context.Background(), db, owned, fixture, "raw response/credential", "COMPLETE", 0))
	require.Nil(t, QueueProbe(context.Background(), db, owned, fixture, observed.Add(7*24*time.Hour)))
	appeared, probeErr := ObserveProbeListing(context.Background(), db, owned, fixture, false, observed)
	require.Nil(t, probeErr)
	require.False(t, appeared)
	appeared, probeErr = ObserveProbeListing(context.Background(), dalgorm.NewDalgorm(database), owned, fixture, true, observed)
	require.Nil(t, probeErr)
	require.True(t, appeared, "reappearance survives process restart")
	appeared, probeErr = ObserveProbeListing(context.Background(), db, owned, fixture, true, observed.Add(time.Hour))
	require.Nil(t, probeErr)
	require.False(t, appeared, "continuous listing does not bypass seven-day scheduling")
	j := job(1)
	j.CheckRunID = 1001
	j.Steps = json.RawMessage(`[]`)
	snapshot := Snapshot{Identity: fixture, State: Complete, Jobs: []Job{j}, ObservedAt: observed}
	progress := RESTProgress{Identity: fixture, Endpoint: "https://api.github.com/", NextPage: 2, Expected: 2, Jobs: []Job{j}, RunHash: strings.Repeat("a", 64)}
	progress.Identity.Repository = "owner/renamed" // canonical name learned before budget exhaustion
	require.Nil(t, SaveRESTProgress(context.Background(), db, owned, progress))
	// Seed the known union before upstream enumeration. A disappeared legacy
	// run and a checkpoint-only run must survive an empty/new listing.
	require.Nil(t, db.Create(&githubModels.GithubRun{ConnectionId: 52, RepoId: 100, ID: 7, RunAttempt: 1, Status: "completed", GithubCreatedAt: &listingStart}))
	require.Nil(t, db.Create(&Record{Connection: 52, RepositoryID: 100, Run: 8, Attempt: 1, State: string(SourceUnavailable), ObservedAt: observed}))
	before, upper := listingStart.Add(-time.Second), listingStart.Add(time.Second)
	for _, row := range []githubModels.GithubRun{
		{ConnectionId: 52, RepoId: 100, ID: 4, GithubCreatedAt: &before},
		{ConnectionId: 52, RepoId: 100, ID: 5, GithubCreatedAt: &upper},
		{ConnectionId: 52, RepoId: 100, ID: 6},
		{ConnectionId: 52, RepoId: 100, ID: 9}, // this date is recovered by the fresh listing
	} {
		require.Nil(t, db.Create(&row))
	}
	// A candidate from an older period is retained physically, not reselected.
	require.Nil(t, db.Create(&RunWorkItem{Connection: 52, RepositoryID: 100, RunID: 4, Selected: true, CandidateCreatedAt: &before, RunBody: []byte(`{"id":4}`)}))
	listingCalls := 0
	brokenFetch := listingFetch(t, func(context.Context, string, url.Values) (int, []byte, error) {
		listingCalls++
		return 503, []byte(`{}`), nil
	})
	_, listingErr := CollectRunWorkset(context.Background(), db, owned, listingStart, listingStart.Add(time.Second), brokenFetch)
	require.Error(t, listingErr)
	_, readErr := ReadRunWorkset(context.Background(), db, owned, 0, 10)
	require.NotNil(t, readErr, "failed enumeration cannot become coverage")
	var stagedIDs []int64
	require.Nil(t, db.Pluck("run_id", &stagedIDs, dal.From(&RunWorkItem{}), dal.Where("selected=?", true), dal.Orderby("run_id ASC")))
	require.Equal(t, []int64{6, 7, 8, 9, 11}, stagedIDs, "known tool, gap and checkpoint-only IDs are retained before HTTP")
	goodFetch := listingFetch(t, func(context.Context, string, url.Values) (int, []byte, error) {
		listingCalls++
		return 200, listingPage(t, 1, []json.RawMessage{listingRow(t, 9, listingStart, "completed")}), nil
	})
	work, listingErr := CollectRunWorkset(context.Background(), db, owned, listingStart, listingStart.Add(time.Second), goodFetch)
	require.NoError(t, listingErr)
	require.True(t, work.Sealed)
	require.Zero(t, work.UnknownDateCount, "unlisted undated history is retained but is not current collection work")
	var retained RunWorkItem
	require.Nil(t, db.First(&retained, dal.Where("run_id=?", 4)))
	require.False(t, retained.Selected)
	require.NotEmpty(t, retained.RunBody)
	toolCount, toolErr := db.Count(dal.From(&githubModels.GithubRun{}))
	require.Nil(t, toolErr)
	require.EqualValues(t, 5, toolCount, "period selection must not delete legacy history")
	require.EqualValues(t, 1, work.Count, "only newly listed rows count as enumeration")
	items, readErr := ReadRunWorkset(context.Background(), dalgorm.NewDalgorm(database), owned, 0, 10)
	require.Nil(t, readErr)
	require.Len(t, items, 1, "old missing runs cannot exhaust the new collection's recovery budget")
	require.EqualValues(t, 9, items[0].RunID)
	require.True(t, items[0].Listed)
	require.NotEmpty(t, items[0].RunBody)
	for _, run := range []int64{6, 7, 8, 11} {
		var archived RunWorkItem
		require.Nil(t, db.First(&archived, dal.Where("run_id=?", run)))
		require.False(t, archived.Selected)
		require.False(t, archived.Listed)
	}
	var oldGap Record
	require.Nil(t, db.First(&oldGap, dal.Where("run=?", 8)))
	require.Equal(t, string(SourceUnavailable), oldGap.State, "absence is not converted to successful collection")
	_, listingErr = CollectRunWorkset(context.Background(), db, owned, listingStart, listingStart.Add(time.Second), goodFetch)
	require.NoError(t, listingErr)
	require.Equal(t, 2, listingCalls, "sealed same-task enumeration is idempotent")
	_, listingErr = CollectRunWorkset(context.Background(), db, owned, listingStart.Add(-time.Second), listingStart.Add(time.Second), goodFetch)
	require.Error(t, listingErr, "same-task interval cannot change")
	require.Nil(t, db.Delete(&Record{}, dal.Where("run=?", 8)))
	require.Nil(t, db.UpdateColumn(&RunWorkItem{}, "candidate_created_at", before, worksetWhere(owned), dal.Where("run_id=?", 6)))
	require.NoError(t, RefreshUnknownDates(context.Background(), db, owned))
	var dated RunWorkset
	require.NoError(t, db.First(&dated, worksetWhere(owned)))
	require.Zero(t, dated.UnknownDateCount, "last recovered legacy date must persist a zero unknown count")

	resumed, progressErr := LoadRESTProgress(context.Background(), dalgorm.NewDalgorm(database), owned, fixture)
	require.Nil(t, progressErr)
	require.Equal(t, progress, resumed)
	publish := func(tx dal.Transaction, s Snapshot) errors.Error {
		return tx.CreateOrUpdate(&publicationFixture{ID: 1, Value: s.ObservedAt.Format(time.RFC3339)})
	}
	current, err := SaveOwned(context.Background(), db, snapshot, owned, publish)
	require.Nil(t, err)
	require.EqualValues(t, 1, current.Generation)
	replayed, replayErr := SaveOwned(context.Background(), db, snapshot, current, func(dal.Transaction, Snapshot) errors.Error {
		t.Fatal("same-task replay must not invoke the publisher again")
		return nil
	})
	require.Nil(t, replayErr)
	require.Equal(t, current, replayed)
	changedPayload := snapshot
	changedPayload.Jobs = append([]Job{}, snapshot.Jobs...)
	changedPayload.Jobs[0].Name = "changed after publication"
	_, replayErr = SaveOwned(context.Background(), db, changedPayload, current, publish)
	require.NotNil(t, replayErr, "a fixed task cannot silently replace its already published family")

	require.NotNil(t, DiscardRESTProgress(context.Background(), db, owned, fixture), "stale owner must not erase a candidate")
	require.Nil(t, DiscardRESTProgress(context.Background(), db, current, fixture))
	empty, progressErr := LoadRESTProgress(context.Background(), db, current, fixture)
	require.Nil(t, progressErr)
	require.Zero(t, empty.NextPage)
	_, err = SaveOwned(context.Background(), db, snapshot, owned, publish)
	require.NotNil(t, err, "old generation must not overwrite")
	require.NotNil(t, SaveFamilyDiagnostic(context.Background(), db, owned, fixture, "PARENT_UPDATED", "COMPLETE", 0))
	require.NoError(t, database.Exec("UPDATE _devlake_cci_collection_receipts SET cancel_requested=true").Error)
	snapshot.ObservedAt = observed.Add(time.Hour)
	_, err = SaveOwned(context.Background(), db, snapshot, current, publish)
	require.NotNil(t, err, "cancelled receipt must not publish")
	require.NotNil(t, SaveFamilyDiagnostic(context.Background(), db, current, fixture, "PARENT_UPDATED", "COMPLETE", 0))
	require.NoError(t, database.Exec("UPDATE _devlake_cci_collection_receipts SET cancel_requested=false").Error)
	require.NoError(t, database.Exec("UPDATE _devlake_cci_source_control SET held=true,blueprints='[159]'").Error)
	_, err = SaveOwned(context.Background(), db, snapshot, current, publish)
	require.NotNil(t, err, "source change must fence publication")
	require.NoError(t, database.Exec("UPDATE _devlake_cci_source_control SET held=false").Error)
	connection.Endpoint = "https://changed.example/api/v3/"
	require.Nil(t, db.UpdateAllColumn(&connection))
	_, err = SaveOwned(context.Background(), db, snapshot, current, publish)
	require.NotNil(t, err, "endpoint change with the same token must invalidate the lease")
	connection.Endpoint = ""
	connection.Token = "fixture-principal-b"
	require.Nil(t, db.UpdateAllColumn(&connection))
	_, err = SaveOwned(context.Background(), db, snapshot, current, publish)
	require.NotNil(t, err, "credential change must invalidate the lease")
	changed := current
	changed.Principal = PrincipalHash(connection.Endpoint, connection.Token)
	_, err = AcquireScope(context.Background(), db, changed)
	require.NotNil(t, err, "same request cannot reacquire with a changed principal")
	var saved publicationFixture
	require.Nil(t, db.First(&saved))
	require.Equal(t, observed.Format(time.RFC3339), saved.Value)
	var scope ScopeFence
	require.Nil(t, db.First(&scope))
	require.EqualValues(t, 1, scope.Generation, "failed publication must not advance generation")
}
