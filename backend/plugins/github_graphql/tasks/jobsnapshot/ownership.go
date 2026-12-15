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
	githubModels "github.com/apache/incubator-devlake/plugins/github/models"
	"regexp"
	"strings"

	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	core "github.com/apache/incubator-devlake/core/models"
)

// Lease binds publication to an existing CCI receipt and immutable task options.
// It is not another CCI adoption/approval record. Generation is optimistic locking
// of the published scope: a late response cannot overwrite a newer publication.
type Lease struct {
	Instance     string
	Request      string
	Pipeline     uint64
	Task         uint64
	Connection   uint64
	RepositoryID int64
	OptionsHash  string
	Principal    string `gorm:"type:varchar(64)"`
	Generation   uint64
}

type ScopeFence struct {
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

func (ScopeFence) TableName() string { return "_tool_github_snapshot_scopes" }

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func OptionsHash(options map[string]interface{}) (string, error) {
	raw, err := json.Marshal(options)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}

// validateLease holds the existing source-control, receipt, pipeline and task rows
// through commit. Cancellation or source changes cannot race the final write.
func validateLease(ctx context.Context, tx dal.Transaction, lease Lease) errors.Error {
	if ctx == nil || ctx.Err() != nil {
		return errors.Default.New("GitHub publication cancelled")
	}
	if !uuidPattern.MatchString(lease.Instance) || !uuidPattern.MatchString(lease.Request) || lease.Pipeline == 0 || lease.Task == 0 || lease.Connection == 0 || lease.RepositoryID <= 0 || len(lease.OptionsHash) != 64 || len(lease.Principal) != 64 {
		return errors.BadInput.New("invalid GitHub publication lease")
	}
	var control struct {
		ID         uint64
		Held       bool
		Blueprints string
	}
	if err := tx.First(&control, dal.From("_devlake_cci_source_control"), dal.Where("id=?", 1), dal.Lock(true, false)); err != nil {
		return err
	}
	var instance struct {
		ID       uint64
		Instance string
	}
	if err := tx.First(&instance, dal.From("_devlake_cci_collection_instance"), dal.Where("id=?", 1)); err != nil {
		return err
	}
	if instance.Instance != lease.Instance {
		return errors.Default.New("GitHub publication instance changed")
	}
	var receipt struct {
		Request         string
		Blueprint       uint64
		Pipeline        uint64
		CancelRequested bool
	}
	if err := tx.First(&receipt, dal.From("_devlake_cci_collection_receipts"), dal.Where("request=?", lease.Request), dal.Lock(true, false)); err != nil {
		return err
	}
	if receipt.Pipeline != lease.Pipeline || receipt.CancelRequested {
		return errors.Default.New("GitHub publication receipt changed")
	}
	if control.Held {
		var protected []uint64
		if json.Unmarshal([]byte(control.Blueprints), &protected) != nil {
			return errors.Default.New("invalid source-control fence")
		}
		for _, blueprint := range protected {
			if blueprint == receipt.Blueprint {
				return errors.Default.New("GitHub source change in progress")
			}
		}
	}
	var pipeline core.Pipeline
	if err := tx.First(&pipeline, dal.Where("id=?", lease.Pipeline), dal.Lock(true, false)); err != nil {
		return err
	}
	if pipeline.BlueprintId != receipt.Blueprint || pipeline.Status != core.TASK_RUNNING || pipeline.FinishedAt != nil || pipeline.SkipCollectors {
		return errors.Default.New("GitHub publication pipeline is not active")
	}
	var task core.Task
	if err := tx.First(&task, dal.Where("id=?", lease.Task), dal.Lock(true, false)); err != nil {
		return err
	}
	hash, err := OptionsHash(task.Options)
	if err != nil || hash != lease.OptionsHash || task.PipelineId != lease.Pipeline || task.Plugin != "github_graphql" || task.Status != core.TASK_RUNNING || task.FinishedAt != nil {
		return errors.Default.New("GitHub publication task changed")
	}
	// Decode numeric identities through JSON, accepting the same integer-valued
	// JSON numbers that the task options decoder accepts, without lossy casts.
	raw, e := json.Marshal(task.Options)
	if e != nil {
		return errors.Convert(e)
	}
	var options struct {
		Connection uint64 `json:"connectionId"`
		Repository int64  `json:"githubId"`
	}
	if json.Unmarshal(raw, &options) != nil || options.Connection != lease.Connection || options.Repository != lease.RepositoryID {
		return errors.Default.New("GitHub publication scope changed")
	}
	var connection githubModels.GithubConnection
	if e := tx.First(&connection, dal.Where("id=?", lease.Connection), dal.Lock(true, false)); e != nil {
		return e
	}
	if PrincipalHash(connection.Endpoint, connection.Token) != lease.Principal {
		return errors.Default.New("GitHub publication endpoint or credential changed")
	}
	return nil
}

// PrincipalHash binds the exact first token used by GraphQL to its API endpoint.
// Numeric repository/run IDs are not globally unique across GitHub installations.
// The plaintext token never enters scope records, error strings, or UI evidence.
func PrincipalHash(endpoint, token string) string {
	raw, _ := json.Marshal([]string{endpoint, strings.Split(token, ",")[0]})
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

// AcquireScope only replaces a former owner after its pipeline has terminated.
// Receipt pipelines cannot rerun; a new request is required after termination.
// Backend database ownership and existing receipt writer-drain remain mandatory.
func AcquireScope(ctx context.Context, db dal.Dal, lease Lease) (Lease, errors.Error) {
	if db == nil {
		return Lease{}, errors.BadInput.New("missing GitHub publication database")
	}
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	if err := validateLease(ctx, tx, lease); err != nil {
		return Lease{}, err
	}
	scope := ScopeFence{Connection: lease.Connection, RepositoryID: lease.RepositoryID}
	if err := tx.CreateIfNotExist(&scope); err != nil {
		return Lease{}, err
	}
	if err := tx.First(&scope, dal.Where("connection=? AND repository_id=?", lease.Connection, lease.RepositoryID), dal.Lock(true, false)); err != nil {
		return Lease{}, err
	}
	if scope.Pipeline != 0 && (scope.Request != lease.Request || scope.Task != lease.Task) {
		var previous core.Pipeline
		if err := tx.First(&previous, dal.Where("id=?", scope.Pipeline)); err != nil {
			return Lease{}, err
		}
		if previous.FinishedAt == nil || (previous.Status != core.TASK_COMPLETED && previous.Status != core.TASK_FAILED && previous.Status != core.TASK_CANCELLED && previous.Status != core.TASK_PARTIAL) {
			return Lease{}, errors.Default.New("GitHub scope still has an active writer")
		}
	}
	if scope.Request == lease.Request && scope.Task == lease.Task && (scope.OptionsHash != lease.OptionsHash || scope.Principal != lease.Principal || scope.Instance != lease.Instance) {
		return Lease{}, errors.Default.New("GitHub resumed scope configuration changed")
	}
	scope.Instance, scope.Request, scope.Pipeline, scope.Task, scope.OptionsHash, scope.Principal = lease.Instance, lease.Request, lease.Pipeline, lease.Task, lease.OptionsHash, lease.Principal
	if err := tx.UpdateAllColumn(&scope); err != nil {
		return Lease{}, err
	}
	if err := tx.Commit(); err != nil {
		return Lease{}, err
	}
	lease.Generation = scope.Generation
	return lease, nil
}

func SaveOwned(ctx context.Context, db dal.Dal, snapshot Snapshot, lease Lease, publish Publish) (Lease, errors.Error) {
	if snapshot.Identity.Connection != lease.Connection || snapshot.Identity.RepositoryID != lease.RepositoryID {
		return lease, errors.BadInput.New("GitHub snapshot is outside its lease")
	}
	snapshot.principal, snapshot.request, snapshot.generation = lease.Principal, lease.Request, lease.Generation+1
	err := save(db, snapshot, lease.Pipeline, lease.Task, publish, func(tx dal.Transaction) errors.Error {
		scope, err := lockOwnedScope(ctx, tx, lease)
		if err != nil {
			return err
		}
		newer, err := tx.Count(dal.From(&Record{}), dal.Where("connection=? AND repository_id=? AND run=? AND attempt>? AND complete_at IS NOT NULL", lease.Connection, lease.RepositoryID, snapshot.Identity.Run, snapshot.Identity.Attempt))
		if err != nil {
			return err
		}
		if newer != 0 {
			return errors.Default.New("GitHub attempt has a newer published generation")
		}
		scope.Generation++
		if ctx.Err() != nil {
			return errors.Default.New("GitHub publication cancelled")
		}
		return tx.UpdateAllColumn(scope)
	}, ctx)
	if err == alreadyPublished {
		return lease, nil
	}
	if err != nil {
		return lease, err
	}
	lease.Generation++
	return lease, nil
}

func lockOwnedScope(ctx context.Context, tx dal.Transaction, lease Lease) (*ScopeFence, errors.Error) {
	if err := validateLease(ctx, tx, lease); err != nil {
		return nil, err
	}
	var scope ScopeFence
	if err := tx.First(&scope, dal.Where("connection=? AND repository_id=?", lease.Connection, lease.RepositoryID), dal.Lock(true, false)); err != nil {
		return nil, err
	}
	if scope.Instance != lease.Instance || scope.Request != lease.Request || scope.Pipeline != lease.Pipeline || scope.Task != lease.Task || scope.OptionsHash != lease.OptionsHash || scope.Principal != lease.Principal || scope.Generation != lease.Generation || scope.Generation == ^uint64(0) {
		return nil, errors.Default.New("GitHub publication owner or generation changed")
	}
	return &scope, nil
}
