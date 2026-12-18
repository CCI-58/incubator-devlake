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

package tasks

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/apache/incubator-devlake/core/dal"
	coreerrors "github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/models/common"
	githubTasks "github.com/apache/incubator-devlake/plugins/github/tasks"
	"github.com/apache/incubator-devlake/plugins/github_graphql/tasks/jobsnapshot"
)

// FamilyPublication is owned by one collection task. Its lease advances after
// each committed family; never share it between concurrent batch publishers.
// RESTLimit is the confirmed REST limit for this exact principal, not the GraphQL
// point budget, a token-pool multiplied limit, or a guessed default.
type FamilyPublication struct {
	DB           dal.Dal
	Lease        jobsnapshot.Lease
	Data         *githubTasks.GithubTaskData
	Origin       common.RawDataOrigin
	RESTEndpoint string
	RESTClient   *http.Client
	RESTTimeout  time.Duration
	RESTLimit    int
	Recovery     bool
}

type FamilyBatchOutcome struct {
	Complete    int
	Unavailable []jobsnapshot.Identity
	Deferred    []jobsnapshot.Identity
}

// PublishBatch joins the all-pages reader, durable fallback and fenced atomic
// publication. The collection driver must persist its workset before calling,
// and must end incomplete if Unavailable/Deferred is nonempty. This function
// does not certify period coverage, task success, or downstream DORA completion.
// Unknown failure returns an error even if earlier healthy families committed;
// existing CCI publication gates must withhold this pipeline's metric results.
func (p *FamilyPublication) PublishBatch(ctx context.Context, inputs []FamilyInput, pageSize int, observed time.Time) (FamilyBatchOutcome, error) {
	var outcome FamilyBatchOutcome
	if p == nil || p.DB == nil || p.Data == nil || p.Data.Options == nil || p.Data.GraphqlClient == nil ||
		p.Data.Options.ConnectionId != p.Lease.Connection || int64(p.Data.Options.GithubId) != p.Lease.RepositoryID {
		return outcome, fmt.Errorf("invalid GitHub family publication owner")
	}
	for _, input := range inputs {
		if input.Identity.Connection != p.Lease.Connection || input.Identity.RepositoryID != p.Lease.RepositoryID {
			return outcome, fmt.Errorf("GitHub family batch crosses collection scope")
		}
	}
	families, err := ReadJobFamilies(ctx, inputs, pageSize, observed, p.Data.GraphqlClient.QueryWithMetadata)
	if err != nil {
		return outcome, err
	}
	// Publish verified healthy families first so an unavailable REST target
	// cannot prevent unrelated families in this batch from being preserved.
	for _, family := range families {
		if family.NeedsREST {
			continue
		}
		if err := p.publish(ctx, family.Snapshot); err != nil {
			return outcome, err
		}
		outcome.Complete++
	}
	err = p.resolveFallback(ctx, families, observed, true, &outcome)
	return outcome, err
}

// PublishMissing reconciles a known run absent from the complete list. Its
// previously observed identity is only a lookup key, never a new complete proof.
func (p *FamilyPublication) PublishMissing(ctx context.Context, id jobsnapshot.Identity, observed time.Time) (FamilyBatchOutcome, error) {
	var outcome FamilyBatchOutcome
	if id.Connection != p.Lease.Connection || id.RepositoryID != p.Lease.RepositoryID {
		return outcome, fmt.Errorf("GitHub missing run crosses scope")
	}
	families := []FamilyResult{{NeedsREST: true, RESTReason: "NOT_LISTED", Snapshot: jobsnapshot.Snapshot{Identity: id}}}
	err := p.resolveFallback(ctx, families, observed, false, &outcome)
	return outcome, err
}

func (p *FamilyPublication) fallbackFetch(id jobsnapshot.Identity, reason *string) (jobsnapshot.Fetch, error) {
	started := false
	var recoveryCursor jobsnapshot.RecoveryProbeCursor
	return jobsnapshot.NewBudgetedFetch(p.RESTEndpoint, p.RESTClient, p.RESTTimeout, func(ctx context.Context) (bool, error) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if p.Recovery {
			return jobsnapshot.ReserveRecoveryProbe(ctx, p.DB, p.Lease, id, p.RESTLimit, &recoveryCursor, reason)
		}
		return jobsnapshot.ReserveTargetProbeReason(p.DB, p.Lease, id, p.RESTLimit, &started, reason)
	})
}

func (p *FamilyPublication) resolveFallback(ctx context.Context, families []FamilyResult, observed time.Time, listed bool, outcome *FamilyBatchOutcome) error {
	for _, family := range families {
		if !family.NeedsREST {
			continue
		}
		id := family.Snapshot.Identity
		var prior jobsnapshot.Record
		readErr := p.DB.First(&prior, dal.Where("connection=? AND repository_id=? AND run=? AND attempt=?", id.Connection, id.RepositoryID, id.Run, id.Attempt))
		if readErr != nil && !p.DB.IsErrorNotFound(readErr) {
			return readErr
		}
		next := observed
		if readErr == nil && prior.Principal == p.Lease.Principal && prior.NextProbe != nil {
			next = *prior.NextProbe
		}
		if err := jobsnapshot.QueueProbe(ctx, p.DB, p.Lease, id, next); err != nil {
			return err
		}
		appeared, listingErr := jobsnapshot.ObserveProbeListing(ctx, p.DB, p.Lease, id, listed, observed)
		if listingErr != nil {
			return listingErr
		}
		if !appeared && readErr == nil && prior.State == string(jobsnapshot.SourceUnavailable) && prior.Principal == p.Lease.Principal && !prior.GapSchedule.Due(observed) {
			if err := jobsnapshot.SaveFamilyDiagnostic(ctx, p.DB, p.Lease, id, family.RESTReason, "BACKOFF", 0); err != nil {
				return err
			}
			outcome.Deferred = append(outcome.Deferred, id)
			continue
		}
		var deferredReason string
		fetch, fetchErr := p.fallbackFetch(id, &deferredReason)
		if fetchErr != nil {
			return fetchErr
		}
		progress, loadErr := jobsnapshot.LoadRESTProgress(ctx, p.DB, p.Lease, id)
		if loadErr != nil {
			return loadErr
		}
		// Preserve the last non-success status, even if the resolver performs a
		// successful repository visibility probe afterwards. No body is recorded.
		httpStatus := 0
		observedFetch := func(ctx context.Context, path string, query url.Values) (int, []byte, error) {
			status, body, err := fetch(ctx, path, query)
			if status >= 300 {
				httpStatus = status
			}
			return status, body, err
		}
		snapshot, err := jobsnapshot.ResolveRESTResumable(ctx, id, p.RESTEndpoint, observedFetch, observed, &progress, func(next jobsnapshot.RESTProgress) error {
			if err := jobsnapshot.SaveRESTProgress(ctx, p.DB, p.Lease, next); err != nil {
				return err
			}
			return nil
		})
		if errors.Is(err, jobsnapshot.ErrProbeBudget) {
			if saveErr := jobsnapshot.SaveFamilyDiagnostic(ctx, p.DB, p.Lease, id, family.RESTReason, deferredReason, httpStatus); saveErr != nil {
				return saveErr
			}
			outcome.Deferred = append(outcome.Deferred, id)
			continue // never discard progress, publish partial jobs or record 404
		}
		if err != nil {
			// Unknown failure invalidates its candidate. If ownership/cancellation
			// prevents cleanup, leave it fenced for the next owner's validation;
			// never fall back to an unguarded delete.
			if saveErr := jobsnapshot.SaveFamilyDiagnostic(ctx, p.DB, p.Lease, id, family.RESTReason, "REST_ERROR", httpStatus); saveErr != nil {
				return fmt.Errorf("GitHub REST failed; diagnostic persistence failed: %w", err)
			}
			cleanupErr := jobsnapshot.DiscardRESTProgress(ctx, p.DB, p.Lease, id)
			if cleanupErr != nil {
				return fmt.Errorf("GitHub REST failed and candidate cleanup is unconfirmed: %w", err)
			}
			return err
		}
		if err := p.publish(ctx, snapshot); err != nil {
			return err
		}
		if err := jobsnapshot.DiscardRESTProgress(ctx, p.DB, p.Lease, snapshot.Identity); err != nil {
			return err
		}
		if saveErr := jobsnapshot.SaveFamilyDiagnostic(ctx, p.DB, p.Lease, snapshot.Identity, family.RESTReason, string(snapshot.State), httpStatus); saveErr != nil {
			return saveErr
		}
		if snapshot.State == jobsnapshot.Complete {
			outcome.Complete++
		} else {
			outcome.Unavailable = append(outcome.Unavailable, snapshot.Identity)
		}
	}
	return nil
}

func (p *FamilyPublication) publish(ctx context.Context, snapshot jobsnapshot.Snapshot) error {
	lease, err := jobsnapshot.SaveOwned(ctx, p.DB, snapshot, p.Lease, func(tx dal.Transaction, value jobsnapshot.Snapshot) coreerrors.Error {
		if err := jobsnapshot.PublishRunFamily(tx, value, p.Data, p.Origin); err != nil {
			return err
		}
		if value.State == jobsnapshot.Complete {
			if p.Recovery {
				if err := jobsnapshot.CompleteFamilyProgress(tx, p.Lease, value.Identity); err != nil {
					return err
				}
			}
			return jobsnapshot.CompleteFamilyDiagnostic(tx, p.Lease, value.Identity)
		}
		return nil
	})
	if err != nil {
		return err
	}
	p.Lease = lease
	if snapshot.State == jobsnapshot.Complete {
		if err := jobsnapshot.CompleteProbe(ctx, p.DB, p.Lease, snapshot.Identity); err != nil {
			return err
		}
		return jobsnapshot.DiscardRESTProgress(ctx, p.DB, p.Lease, snapshot.Identity)
	}
	var saved jobsnapshot.Record
	id := snapshot.Identity
	if err := p.DB.First(&saved, dal.Where("connection=? AND repository_id=? AND run=? AND attempt=?", id.Connection, id.RepositoryID, id.Run, id.Attempt)); err != nil {
		return err
	}
	if saved.NextProbe == nil {
		return fmt.Errorf("unavailable family has no reprobe schedule")
	}
	return jobsnapshot.QueueProbe(ctx, p.DB, p.Lease, id, *saved.NextProbe)
}
