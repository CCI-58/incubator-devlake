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

	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
)

// RESTCandidate stores only one in-progress attempt per run. It is not a normal
// snapshot or coverage certificate, and survives request/window rollover.
type RESTCandidate struct {
	Connection   uint64 `gorm:"primaryKey;autoIncrement:false"`
	RepositoryID int64  `gorm:"primaryKey;autoIncrement:false"`
	Run          int64  `gorm:"primaryKey;autoIncrement:false"`
	Attempt      int
	OptionsHash  string `gorm:"type:varchar(64)"`
	Principal    string `gorm:"type:varchar(64)"`
	Payload      []byte `gorm:"type:longblob"`
}

func (RESTCandidate) TableName() string { return "_tool_github_rest_candidates" }

func SaveRESTProgress(ctx context.Context, db dal.Dal, lease Lease, progress RESTProgress) errors.Error {
	id := progress.Identity
	if db == nil || !id.valid() || id.Connection != lease.Connection || id.RepositoryID != lease.RepositoryID || progress.NextPage < 2 || progress.NextPage > 10001 || progress.Expected < 0 || progress.Jobs == nil || len(progress.Jobs) > progress.Expected || len(progress.RunHash) != 64 {
		return errors.BadInput.New("invalid GitHub REST candidate")
	}
	payload, err := json.Marshal(progress)
	if err != nil || len(payload) > 16*1024*1024 {
		return errors.BadInput.New("GitHub REST candidate exceeds limit")
	}
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	if _, err := lockOwnedScope(ctx, tx, lease); err != nil {
		return err
	}
	row := RESTCandidate{Connection: lease.Connection, RepositoryID: lease.RepositoryID, Run: id.Run, Attempt: id.Attempt, OptionsHash: lease.OptionsHash, Principal: lease.Principal, Payload: payload}
	if err := tx.CreateOrUpdate(&row); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return errors.Convert(ctx.Err())
	}
	return tx.Commit()
}

func LoadRESTProgress(ctx context.Context, db dal.Dal, lease Lease, id Identity) (RESTProgress, errors.Error) {
	var empty RESTProgress
	if db == nil || !id.valid() || id.Connection != lease.Connection || id.RepositoryID != lease.RepositoryID {
		return empty, errors.BadInput.New("invalid GitHub REST candidate scope")
	}
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	if _, err := lockOwnedScope(ctx, tx, lease); err != nil {
		return empty, err
	}
	var row RESTCandidate
	where := dal.Where("connection=? AND repository_id=? AND run=?", id.Connection, id.RepositoryID, id.Run)
	err := tx.First(&row, where)
	if tx.IsErrorNotFound(err) {
		return empty, nil
	}
	if err != nil {
		return empty, err
	}
	if row.Attempt != id.Attempt || row.OptionsHash != lease.OptionsHash || row.Principal != lease.Principal {
		if err := tx.Delete(&RESTCandidate{}, where); err != nil {
			return empty, err
		}
		return empty, tx.Commit()
	}
	var progress RESTProgress
	if len(row.Payload) > 16*1024*1024 || json.Unmarshal(row.Payload, &progress) != nil || !sameRESTTarget(progress.Identity, id) {
		return empty, errors.Default.New("GitHub REST candidate identity invalid")
	}
	return progress, nil
}

// DiscardRESTProgress is used only after publication or invalidation, never for
// mere budget exhaustion. Ownership is rechecked so a late failure cannot erase
// another task's candidate.
func DiscardRESTProgress(ctx context.Context, db dal.Dal, lease Lease, id Identity) errors.Error {
	if db == nil || !id.valid() || id.Connection != lease.Connection || id.RepositoryID != lease.RepositoryID {
		return errors.BadInput.New("invalid GitHub REST candidate scope")
	}
	tx := db.Begin()
	defer func() { _ = tx.Rollback() }()
	if _, err := lockOwnedScope(ctx, tx, lease); err != nil {
		return err
	}
	if err := tx.Delete(&RESTCandidate{}, dal.Where("connection=? AND repository_id=? AND run=? AND attempt=?", id.Connection, id.RepositoryID, id.Run, id.Attempt)); err != nil {
		return err
	}
	return tx.Commit()
}

// Repository spelling is resolved again from its stable ID before any page is
// resumed. A canonical rename captured in a checkpoint need not equal the old
// spelling still stored in CCI's connection options.
func sameRESTTarget(a, b Identity) bool {
	if !a.valid() || !b.valid() {
		return false
	}
	a.Repository, b.Repository = "", ""
	return a == b
}
