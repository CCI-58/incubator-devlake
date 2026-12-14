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
	tables := []interface{}{&Record{}, &ScopeFence{}, &RESTCandidate{}, &publicationFixture{}, &core.Task{}, &core.Pipeline{}, &githubModels.GithubConnection{}}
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
	owned, err := AcquireScope(context.Background(), db, lease)
	require.Nil(t, err)
	j := job(1)
	j.CheckRunID = 1001
	j.Steps = json.RawMessage(`[]`)
	snapshot := Snapshot{Identity: fixture, State: Complete, Jobs: []Job{j}, ObservedAt: observed}
	progress := RESTProgress{Identity: fixture, Endpoint: "https://api.github.com/", NextPage: 2, Expected: 2, Jobs: []Job{j}, RunHash: strings.Repeat("a", 64)}
	progress.Identity.Repository = "owner/renamed" // canonical name learned before budget exhaustion
	require.Nil(t, SaveRESTProgress(context.Background(), db, owned, progress))
	resumed, progressErr := LoadRESTProgress(context.Background(), dalgorm.NewDalgorm(database), owned, fixture)
	require.Nil(t, progressErr)
	require.Equal(t, progress, resumed)
	publish := func(tx dal.Transaction, s Snapshot) errors.Error {
		return tx.CreateOrUpdate(&publicationFixture{ID: 1, Value: s.ObservedAt.Format(time.RFC3339)})
	}
	current, err := SaveOwned(context.Background(), db, snapshot, owned, publish)
	require.Nil(t, err)
	require.EqualValues(t, 1, current.Generation)
	require.NotNil(t, DiscardRESTProgress(context.Background(), db, owned, fixture), "stale owner must not erase a candidate")
	require.Nil(t, DiscardRESTProgress(context.Background(), db, current, fixture))
	empty, progressErr := LoadRESTProgress(context.Background(), db, current, fixture)
	require.Nil(t, progressErr)
	require.Zero(t, empty.NextPage)
	_, err = SaveOwned(context.Background(), db, snapshot, owned, publish)
	require.NotNil(t, err, "old generation must not overwrite")
	require.NoError(t, database.Exec("UPDATE _devlake_cci_collection_receipts SET cancel_requested=true").Error)
	snapshot.ObservedAt = observed.Add(time.Hour)
	_, err = SaveOwned(context.Background(), db, snapshot, current, publish)
	require.NotNil(t, err, "cancelled receipt must not publish")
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
