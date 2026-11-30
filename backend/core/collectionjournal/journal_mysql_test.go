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

package collectionjournal_test

import (
	"os"
	"testing"
	"time"

	"github.com/apache/incubator-devlake/core/collectionjournal"
	corecontext "github.com/apache/incubator-devlake/core/context"
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/models"
	"github.com/apache/incubator-devlake/core/models/migrationscripts"
	"github.com/apache/incubator-devlake/core/plugin"
	"github.com/apache/incubator-devlake/impls/dalgorm"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
)

type res struct {
	corecontext.BasicRes
	db dal.Dal
}

func (r res) GetDal() dal.Dal { return r.db }

type taskCtx struct{ plugin.TaskContext }

func (taskCtx) GetName() string                { return "jira" }
func (taskCtx) SyncPolicy() *models.SyncPolicy { return &models.SyncPolicy{} }

type subCtx struct{ plugin.SubTaskContext }

func (subCtx) GetName() string                 { return "convertIssues" }
func (subCtx) TaskContext() plugin.TaskContext { return taskCtx{} }

func TestJournalMysqlMigrationAndRestart(t *testing.T) {
	dsn := os.Getenv("TEST_SOURCE_CONTROL_MYSQL_DSN")
	if dsn == "" {
		t.Skip("isolated MySQL not configured")
	}
	db, err := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	raw, err := db.DB()
	require.NoError(t, err)
	defer raw.Close()
	var database string
	require.NoError(t, db.Raw("SELECT DATABASE()").Scan(&database).Error)
	require.Equal(t, "lake_sourcecontrol_test", database, "refusing to modify a non-test database")
	require.NoError(t, db.Migrator().DropTable(&models.CollectionObservation{}))
	resource := res{db: dalgorm.NewDalgorm(db)}
	var migration plugin.MigrationScript
	for _, script := range migrationscripts.All() {
		if script.Version() == 20261130000001 {
			migration = script
		}
	}
	require.NotNil(t, migration)
	require.Nil(t, migration.Up(resource))
	write := func(record *models.CollectionObservation) errors.Error { return resource.db.Create(record) }
	from := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	until := from.Add(time.Hour)
	for i := 0; i < 2; i++ {
		require.Nil(t, collectionjournal.Run(subCtx{}, 9, 12, func(ctx plugin.SubTaskContext) errors.Error {
			done, err := collectionjournal.Start(ctx, "PROCESSOR", "_raw_jira_api_issues", `{"boardId":136}`, "config", i > 0, &from, &until)
			if err != nil {
				return err
			}
			return done()
		}, write))
	}
	require.Nil(t, migration.Up(resource)) // idempotent schema migration preserves the previous attempt
	var records []models.CollectionObservation
	require.NoError(t, db.Find(&records).Error)
	require.Len(t, records, 8)
	attempts := map[string]bool{}
	for _, r := range records {
		attempts[r.AttemptID] = true
		require.Equal(t, uint64(9), r.PipelineID)
	}
	require.Len(t, attempts, 2)
	// Append-only production writes must not upsert an existing event ID.
	require.NotNil(t, write(&records[0]))
	var count int64
	require.NoError(t, db.Model(&models.CollectionObservation{}).Count(&count).Error)
	require.Equal(t, int64(8), count)
}
