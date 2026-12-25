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

package services

import (
	"fmt"
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/models"
	pluginservices "github.com/apache/incubator-devlake/helpers/pluginhelper/services"
	"github.com/apache/incubator-devlake/impls/dalgorm"
	"github.com/go-playground/validator/v10"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	"os"
	"testing"
	"time"
)

// The root connection must never receive project writes. Only the transaction
// may publish them; failures and panics must leave nothing staged.
type projectTransactionDB struct {
	dal.Dal
	tx *projectTransaction
}

func (d *projectTransactionDB) Begin() dal.Transaction { return d.tx }
func (d *projectTransactionDB) Create(interface{}, ...dal.Clause) errors.Error {
	panic("write outside transaction")
}
func (d *projectTransactionDB) IsDuplicationError(error) bool { return false }

type projectTransaction struct {
	dal.Transaction
	staged       int
	rolledBack   bool
	failAt       int
	panicAt      int
	commitFailed bool
}

func (t *projectTransaction) Create(interface{}, ...dal.Clause) errors.Error {
	t.staged++
	if t.staged == t.panicAt {
		panic("injected write panic")
	}
	if t.staged == t.failAt {
		return errors.Default.New("injected write failure")
	}
	return nil
}
func (t *projectTransaction) Delete(interface{}, ...dal.Clause) errors.Error { return nil }
func (t *projectTransaction) Rollback() errors.Error                         { t.rolledBack = true; t.staged = 0; return nil }
func (t *projectTransaction) Commit() errors.Error {
	t.commitFailed = true
	return errors.Default.New("injected commit failure")
}

func TestProjectTransactionRollback(t *testing.T) {
	originalDB, originalValidator := db, vld
	t.Cleanup(func() { db, vld = originalDB, originalValidator })
	vld = validator.New()
	for _, scenario := range []struct {
		name            string
		failAt, panicAt int
	}{
		{"project", 1, 0}, {"metric", 2, 0}, {"blueprint", 3, 0}, {"commit", 0, 0}, {"panic", 0, 3},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			tx := &projectTransaction{failAt: scenario.failAt, panicAt: scenario.panicAt}
			db = &projectTransactionDB{tx: tx}
			input := &models.ApiInputProject{BaseProject: models.BaseProject{Name: "atomic-project"}, Metrics: []*models.BaseMetric{{PluginName: "dora"}}}
			if scenario.panicAt > 0 {
				require.PanicsWithValue(t, "injected write panic", func() { CreateProject(input) })
			} else {
				output, err := CreateProject(input)
				require.Nil(t, output)
				require.Error(t, err)
			}
			require.True(t, tx.rolledBack)
			require.Zero(t, tx.staged)
			require.Equal(t, scenario.name == "commit", tx.commitFailed)
		})
	}
}

// The observer uses the root connection while the writer holds its transaction.
type projectIsolationDB struct {
	dal.Dal
	beforeBlueprint func()
}

func (d *projectIsolationDB) Begin() dal.Transaction {
	return &projectIsolationTransaction{Transaction: d.Dal.Begin(), beforeBlueprint: d.beforeBlueprint}
}

type projectIsolationTransaction struct {
	dal.Transaction
	beforeBlueprint func()
}

func (t *projectIsolationTransaction) Create(entity interface{}, clauses ...dal.Clause) errors.Error {
	if _, ok := entity.(*models.Blueprint); ok && t.beforeBlueprint != nil {
		t.beforeBlueprint()
		return errors.Default.New("injected blueprint failure")
	}
	return t.Transaction.Create(entity, clauses...)
}

func TestProjectTransactionMysqlIsolation(t *testing.T) {
	dsn := os.Getenv("TEST_SOURCE_CONTROL_MYSQL_DSN")
	if dsn == "" {
		t.Skip("isolated MySQL DSN not configured")
	}
	gdb, err := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	require.NoError(t, err)
	raw, err := gdb.DB()
	require.NoError(t, err)
	defer raw.Close()
	var database string
	require.NoError(t, gdb.Raw("SELECT DATABASE()").Scan(&database).Error)
	require.Equal(t, "lake_sourcecontrol_test", database, "refusing to change a non-test database")
	require.NoError(t, gdb.AutoMigrate(&models.Project{}, &models.ProjectMetricSetting{}, &models.Blueprint{}, &models.BlueprintLabel{}, &models.BlueprintConnection{}, &models.BlueprintScope{}))
	originalDB, originalValidator := db, vld
	t.Cleanup(func() { db, vld = originalDB, originalValidator })
	vld = validator.New()
	name := fmt.Sprintf("atomic-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		gdb.Where("project_name = ?", name).Delete(&models.Blueprint{})
		gdb.Where("project_name = ?", name).Delete(&models.ProjectMetricSetting{})
		gdb.Where("name = ?", name).Delete(&models.Project{})
	})
	observed := false
	root := dalgorm.NewDalgorm(gdb)
	originalManager := bpManager
	t.Cleanup(func() { bpManager = originalManager })
	bpManager = pluginservices.NewBlueprintManager(root)
	db = &projectIsolationDB{Dal: root, beforeBlueprint: func() {
		observed = true
		project, err := GetProject(name)
		require.Nil(t, project)
		require.Error(t, err)
		var count int64
		require.NoError(t, gdb.Model(&models.Project{}).Where("name = ?", name).Count(&count).Error)
		require.Zero(t, count, "uncommitted project leaked to reader")
	}}
	input := &models.ApiInputProject{BaseProject: models.BaseProject{Name: name}, Metrics: []*models.BaseMetric{{PluginName: "dora"}}, Blueprint: &models.Blueprint{Name: name + "-Blueprint", ProjectName: name, Mode: "NORMAL", IsManual: true}}
	output, failure := CreateProject(input)
	require.Nil(t, output)
	require.Error(t, failure)
	require.True(t, observed)
	for _, table := range []string{(models.Project{}).TableName(), (models.ProjectMetricSetting{}).TableName(), (models.Blueprint{}).TableName()} {
		column := "project_name"
		if table == "projects" {
			column = "name"
		}
		var count int64
		require.NoError(t, gdb.Table(table).Where(column+" = ?", name).Count(&count).Error)
		require.Zero(t, count, table)
	}
	db = root
	output, failure = CreateProject(input)
	require.NoError(t, failure)
	require.NotNil(t, output.Blueprint)
	require.NotZero(t, output.Blueprint.ID)
	loaded, failure := GetProject(name)
	require.NoError(t, failure)
	require.Equal(t, output.Blueprint.ID, loaded.Blueprint.ID)
}
