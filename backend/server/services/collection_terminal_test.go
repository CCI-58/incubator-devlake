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
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/apache/incubator-devlake/core/models"
	contextimpl "github.com/apache/incubator-devlake/impls/context"
	"github.com/apache/incubator-devlake/impls/dalgorm"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
)

func receiptFailureFixture() (*models.Pipeline, []models.Task, []models.Subtask) {
	now := time.Now()
	p := &models.Pipeline{Status: models.TASK_FAILED, TotalTasks: 2, FinishedAt: &now}
	p.ID = 20
	tasks := []models.Task{
		{PipelineId: 20, PipelineRow: 1, PipelineCol: 1, Status: models.TASK_FAILED, BeganAt: &now, FinishedAt: &now},
		{PipelineId: 20, PipelineRow: 2, PipelineCol: 1, Status: models.TASK_CREATED},
	}
	tasks[0].ID = 21
	tasks[1].ID = 22
	subs := []models.Subtask{{TaskID: 21, Name: "failed", BeganAt: &now, FinishedAt: &now, IsFailed: true, Message: "original failure"}, {TaskID: 21, Name: "not started"}}
	subs[0].ID = 31
	subs[1].ID = 32
	return p, tasks, subs
}

func TestReceiptFailureResiduals(t *testing.T) {
	p, tasks, subs := receiptFailureFixture()
	ts, ss, ok := receiptFailureResiduals(p, tasks, subs)
	if !ok || len(ts) != 1 || ts[0] != 22 || len(ss) != 1 || ss[0] != 32 {
		t.Fatalf("%v %v %v", ts, ss, ok)
	}
	cases := map[string]func(*models.Pipeline, []models.Task, []models.Subtask){
		"success":                      func(p *models.Pipeline, t []models.Task, s []models.Subtask) { p.Status = models.TASK_COMPLETED },
		"count mismatch":               func(p *models.Pipeline, t []models.Task, s []models.Subtask) { p.TotalTasks++ },
		"duplicate position":           func(p *models.Pipeline, t []models.Task, s []models.Subtask) { t[1].PipelineRow = 1 },
		"unknown status":               func(p *models.Pipeline, t []models.Task, s []models.Subtask) { t[1].Status = "UNKNOWN" },
		"started task":                 func(p *models.Pipeline, t []models.Task, s []models.Subtask) { t[1].BeganAt = p.FinishedAt },
		"missing task finish":          func(p *models.Pipeline, t []models.Task, s []models.Subtask) { t[0].FinishedAt = nil },
		"started subtask":              func(p *models.Pipeline, t []models.Task, s []models.Subtask) { s[1].BeganAt = p.FinishedAt },
		"partial writes":               func(p *models.Pipeline, t []models.Task, s []models.Subtask) { s[1].FinishedRecords = 1 },
		"duplicate subtask":            func(p *models.Pipeline, t []models.Task, s []models.Subtask) { s[1].Name = s[0].Name },
		"subtask under unstarted task": func(p *models.Pipeline, t []models.Task, s []models.Subtask) { s[1].TaskID = 22 },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			p, ts, ss := receiptFailureFixture()
			change(p, ts, ss)
			if _, _, ok := receiptFailureResiduals(p, ts, ss); ok {
				t.Fatal("accepted inconsistent evidence")
			}
		})
	}
}

func TestReceiptCancelKeepsWriterRegistered(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const id = 987654
	if err := runningTasks.Add(id, cancel); err != nil {
		t.Fatal(err)
	}
	defer runningTasks.Remove(id)
	if err := CancelTask(id); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() != context.Canceled || getRunningTaskById(id) == nil {
		t.Fatal("cancel removed writer before join")
	}
	if err := CancelTask(id); err != nil {
		t.Fatal("repeat cancel must be safe", err)
	}
	if err := runningTasks.Add(id, func() {}); err == nil {
		t.Fatal("duplicate writer admitted")
	}
}

func TestReceiptFailureMysqlPersistence(t *testing.T) {
	dsn := os.Getenv("TEST_SOURCE_CONTROL_MYSQL_DSN")
	if dsn == "" {
		t.Skip("isolated MySQL DSN not configured")
	}
	dalgorm.Init("isolated-collection-test-secret")
	g, err := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := g.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var database string
	if err = g.Raw("SELECT DATABASE()").Scan(&database).Error; err != nil || database != "lake_sourcecontrol_test" {
		t.Fatal("refusing non-test database", err)
	}
	old := db
	db = dalgorm.NewDalgorm(g)
	oldRes := basicRes
	basicRes = contextimpl.NewDefaultBasicRes(nil, nil, db)
	defer func() { basicRes = oldRes }()
	defer func() { db = old }()
	for _, m := range []interface{}{&models.Pipeline{}, &models.DbPipelineLabel{}, &models.Task{}, &models.Subtask{}, &collectionReceiptRow{}, &collectionInstance{}} {
		if err = g.Migrator().DropTable(m); err != nil {
			t.Fatal(err)
		}
		if err = g.AutoMigrate(m); err != nil {
			t.Fatal(err)
		}
	}
	p, tasks, subs := receiptFailureFixture()
	p.BlueprintId = 40
	p.FullSync = true
	for _, m := range []interface{}{p, &tasks, &subs, &collectionInstance{ID: 1, Instance: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}} {
		if err = g.Create(m).Error; err != nil {
			t.Fatal(err)
		}
	}
	row := collectionReceiptRow{Request: "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee", Blueprint: 40, Pipeline: 20}
	if err = g.Create(&row).Error; err != nil {
		t.Fatal(err)
	}
	receiptPipelineWriters[20] = true
	r, e := observeCollectionReceipt(row)
	delete(receiptPipelineWriters, 20)
	if e != nil || r.Ended {
		t.Fatal("active writer certified", r, e)
	}
	// A failure after the task update must roll back every normalization write.
	if err = g.Exec("CREATE TRIGGER reject_receipt_normalization BEFORE UPDATE ON _devlake_subtasks FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='injected write failure'").Error; err != nil {
		t.Fatal(err)
	}
	if _, e = observeCollectionReceipt(row); e == nil {
		t.Fatal("write failure was certified")
	}
	var unchanged models.Task
	if err = g.First(&unchanged, 22).Error; err != nil || unchanged.Status != models.TASK_CREATED || unchanged.FinishedAt != nil {
		t.Fatal("normalization did not roll back", unchanged, err)
	}
	if err = g.Exec("DROP TRIGGER reject_receipt_normalization").Error; err != nil {
		t.Fatal(err)
	}
	r, e = observeCollectionReceipt(row)
	if e != nil || !r.Ended || r.Succeeded {
		t.Fatal(r, e)
	}
	var original models.Subtask
	if err = g.First(&original, 31).Error; err != nil || original.Message != "original failure" {
		t.Fatal("original error lost", err)
	}
	var skipped models.Subtask
	if err = g.First(&skipped, 32).Error; err != nil || skipped.FinishedAt == nil || !skipped.IsFailed || skipped.BeganAt != nil {
		t.Fatal("residual not failed", skipped, err)
	}
	again, e := observeCollectionReceipt(row)
	if e != nil || again != r {
		t.Fatal("receipt changed on repeated resolve", again, e)
	}
	if e = allowReceiptTaskStart(22); e == nil {
		t.Fatal("terminal task restarted")
	}
	for _, beforeStartup := range []bool{true, false} {
		t.Run(fmt.Sprintf("cancel-before-startup-%v", beforeStartup), func(t *testing.T) {
			now := time.Now()
			for _, query := range []string{
				"UPDATE _devlake_pipelines SET status='TASK_RUNNING',finished_at=NULL WHERE id=20",
				"UPDATE _devlake_tasks SET status='TASK_RUNNING',finished_at=NULL WHERE id=21",
				"UPDATE _devlake_tasks SET status='TASK_CREATED',finished_at=NULL WHERE id=22",
				"UPDATE _devlake_subtasks SET began_at=NOW(),finished_at=NULL,is_failed=0,message='',finished_records=5 WHERE id=32",
				"UPDATE _devlake_cci_collection_receipts SET cancel_requested=true WHERE pipeline=20",
			} {
				if err := g.Exec(query).Error; err != nil {
					t.Fatal(err)
				}
			}
			if beforeStartup {
				if err := finishCancelledReceiptsAtStartup(); err != nil {
					t.Fatal(err)
				}
				markInterruptedPipelineAs(models.TASK_FAILED) // RESUME_PIPELINES=false is safe too.
			} else {
				markInterruptedPipelineAs(models.TASK_RESUME)
				// Cancellation arrived while waiting to resume; dequeue then tries to start.
				if err := g.Model(&models.Pipeline{}).Where("id=20").Update("status", models.TASK_RUNNING).Error; err != nil {
					t.Fatal(err)
				}
				receiptPipelineWriters[20] = true
				e := allowReceiptTaskStart(21)
				delete(receiptPipelineWriters, 20)
				if e == nil {
					t.Fatal("cancelled resume admitted a writer")
				}
				if err := g.Model(&models.Pipeline{}).Where("id=20").Updates(map[string]interface{}{"status": models.TASK_CANCELLED, "finished_at": now}).Error; err != nil {
					t.Fatal(err)
				}
			}
			var interrupted models.Subtask
			if err := g.First(&interrupted, 32).Error; err != nil || interrupted.BeganAt == nil || interrupted.FinishedAt == nil || !interrupted.IsFailed || interrupted.FinishedRecords != 5 {
				t.Fatal("interrupted evidence lost", interrupted, err)
			}
			result, e := observeCollectionReceipt(row)
			if e != nil || !result.Ended || result.Succeeded {
				t.Fatal("cancel/restart remained stuck", result, e)
			}
		})
	}

}
