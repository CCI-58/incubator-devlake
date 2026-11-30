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
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	coremodels "github.com/apache/incubator-devlake/core/models"
	"github.com/apache/incubator-devlake/core/models/domainlayer/didgen"
	"github.com/apache/incubator-devlake/core/models/domainlayer/ticket"
	"github.com/apache/incubator-devlake/core/periodcoverage"
	"github.com/apache/incubator-devlake/core/plugin"
	"github.com/apache/incubator-devlake/plugins/jira/models"
	"github.com/google/uuid"
)

func issueRawParams(data *JiraTaskData) JiraApiParams {
	p := JiraApiParams{ConnectionId: data.Options.ConnectionId, BoardId: data.Options.BoardId}
	if data.Period != nil {
		p.PeriodRequest = data.Period.ID
	}
	return p
}
func periodIssueJQL(r *periodcoverage.Request, loc *time.Location) string {
	return fmt.Sprintf("resolutiondate >= '%s' AND resolutiondate < '%s' ORDER BY created ASC, id ASC", r.From.In(loc).Format("2006/01/02 15:04"), r.Until.In(loc).Format("2006/01/02 15:04"))
}

type issuePeriodAudit struct {
	sync.Mutex
	jql    string
	total  int
	pages  map[int]bool
	issues map[string]string
}

func newIssuePeriodAudit(jql string) *issuePeriodAudit {
	return &issuePeriodAudit{jql: jql, total: -1, pages: map[int]bool{}, issues: map[string]string{}}
}
func (a *issuePeriodAudit) observe(payload []byte) error {
	var p struct {
		Total   *int              `json:"total"`
		StartAt *int              `json:"startAt"`
		Issues  []json.RawMessage `json:"issues"`
	}
	if json.Unmarshal(payload, &p) != nil || p.Total == nil || p.StartAt == nil || *p.Total < 0 || *p.Total > 100000 || *p.StartAt < 0 {
		return fmt.Errorf("invalid period page")
	}
	a.Lock()
	defer a.Unlock()
	if a.total >= 0 && a.total != *p.Total {
		return fmt.Errorf("period page total changed")
	}
	if a.pages[*p.StartAt] {
		return fmt.Errorf("duplicate period page")
	}
	a.total = *p.Total
	a.pages[*p.StartAt] = true
	for _, raw := range p.Issues {
		var issue struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(raw, &issue) != nil || issue.ID == "" {
			return fmt.Errorf("missing period issue identity")
		}
		if _, found := a.issues[issue.ID]; found {
			return fmt.Errorf("duplicate period issue")
		}
		// Canonical JSON makes whitespace irrelevant; source payload never enters the receipt.
		var canonical interface{}
		if json.Unmarshal(raw, &canonical) != nil {
			return fmt.Errorf("invalid issue")
		}
		bytes, err := json.Marshal(canonical)
		if err != nil {
			return err
		}
		a.issues[issue.ID] = periodcoverage.Hash(bytes)
	}
	if len(a.issues) > a.total {
		return fmt.Errorf("too many period issues")
	}
	return nil
}
func (a *issuePeriodAudit) fingerprint() (string, error) {
	a.Lock()
	defer a.Unlock()
	if a.total < 0 || !a.pages[0] || len(a.issues) != a.total {
		return "", fmt.Errorf("incomplete period pages")
	}
	ids := make([]string, 0, len(a.issues))
	for id := range a.issues {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	parts := []string{a.jql}
	for _, id := range ids {
		parts = append(parts, id+":"+a.issues[id])
	}
	data, err := json.Marshal(parts)
	if err != nil {
		return "", err
	}
	return periodcoverage.Hash(data), nil
}

var CaptureIssuePeriodMeta = plugin.SubTaskMeta{
	Name: "captureIssuePeriod", EntryPoint: CaptureIssuePeriod, EnabledByDefault: false,
	Description: "Capture immutable Jira issue-period facts after verified acquisition and conversion",
	DomainTypes: []string{plugin.DOMAIN_TYPE_TICKET},
}

func CaptureIssuePeriod(ctx plugin.SubTaskContext) errors.Error {
	data := ctx.GetData().(*JiraTaskData)
	if data.Period == nil || data.PeriodAudit == nil {
		return errors.BadInput.New("Jira period context required")
	}
	before, err := data.PeriodAudit.fingerprint()
	if err != nil {
		return errors.Convert(err)
	}
	// A second complete traversal checks membership and payload stability rather
	// than treating a changing offset-paginated result as a complete acquisition.
	check := newIssuePeriodAudit(data.PeriodAudit.jql)
	for offset := 0; ; {
		q := url.Values{"jql": {check.jql}, "startAt": {strconv.Itoa(offset)}, "maxResults": {"100"}, "expand": {"changelog"}}
		res, e := data.ApiClient.Get(fmt.Sprintf("agile/1.0/board/%d/issue", data.Options.BoardId), q, nil)
		if e != nil {
			return e
		}
		bytes, readErr := io.ReadAll(io.LimitReader(res.Body, 32*1024*1024+1))
		res.Body.Close()
		if readErr != nil || len(bytes) > 32*1024*1024 || res.StatusCode != 200 {
			return errors.Default.New("Jira period recheck unavailable")
		}
		if e := check.observe(bytes); e != nil {
			return errors.Convert(e)
		}
		if len(check.issues) == check.total {
			break
		}
		next := len(check.issues)
		if next <= offset {
			return errors.Default.New("Jira period recheck did not advance")
		}
		offset = next
	}
	after, err := check.fingerprint()
	if err != nil || after != before {
		return errors.Default.New("Jira period acquisition changed")
	}
	// The verification scan must still refer to the same board filter.
	if e := CollectBoardFilterEnd(ctx); e != nil {
		return e
	}
	var request coremodels.PeriodRequest
	db := ctx.GetDal()
	if e := db.First(&request, dal.Where("request_id = ?", data.Period.ID)); e != nil {
		return e
	}
	if request.PipelineID == 0 || request.BlueprintID != data.Period.Blueprint || request.ConnectionID != data.Period.Connection || request.BoardID != data.Period.Board || request.Instance != data.Period.Instance || request.Revision != data.Period.Revision || !request.From.Equal(data.Period.From) || !request.Until.Equal(data.Period.Until) {
		return errors.Default.New("Jira period admission mismatch")
	}
	var task coremodels.Task
	if e := db.First(&task, dal.Where("pipeline_id = ? AND plugin = ?", request.PipelineID, "jira")); e != nil {
		return e
	}
	params, _ := json.Marshal(issueRawParams(data))
	var issues []ticket.Issue
	if e := db.All(&issues, dal.Where("_raw_data_table = ? AND _raw_data_params = ?", "_raw_jira_api_issues", string(params))); e != nil {
		return e
	}
	if len(issues) != data.PeriodAudit.total {
		return errors.Default.New("Jira period conversion incomplete")
	}
	expected := make(map[string]bool, len(data.PeriodAudit.issues))
	ids := didgen.NewDomainIdGenerator(&models.JiraIssue{})
	for sourceID := range data.PeriodAudit.issues {
		// The actual converter uses the numeric Jira issue identity.
		parsed, parseErr := strconv.ParseUint(sourceID, 10, 64)
		if parseErr != nil || parsed == 0 {
			return errors.Default.New("Invalid Jira period source identity")
		}
		expected[ids.Generate(data.Options.ConnectionId, parsed)] = true
	}
	facts := make([]periodcoverage.IssueFacts, 0, len(issues))
	for _, i := range issues {
		if !expected[i.Id] {
			return errors.Default.New("Jira period converted identity mismatch")
		}
		delete(expected, i.Id)
		if i.ResolutionDate == nil || i.ResolutionDate.Before(data.Period.From) || !i.ResolutionDate.Before(data.Period.Until) || i.CreatedDate == nil || i.ResolutionDate.Before(*i.CreatedDate) {
			return errors.Default.New("Jira period issue outside acquisition contract")
		}
		facts = append(facts, periodcoverage.IssueFacts{ID: i.Id, Type: i.Type, Status: i.Status, Resolved: i.ResolutionDate, LeadMinutes: i.LeadTimeMinutes})
	}
	payload, err := periodcoverage.EncodeSnapshot(*data.Period, facts)
	if err != nil {
		return errors.Convert(err)
	}
	config, err := json.Marshal([]interface{}{data.Options.ScopeConfig, data.PeriodBoardJQL})
	if err != nil {
		return errors.Convert(err)
	}
	// Create, never upsert: restart/duplicate execution cannot silently replace evidence.
	return db.Create(&coremodels.PeriodSnapshot{RequestID: request.RequestID, EvidenceID: uuid.NewString(), PipelineID: request.PipelineID, TaskID: task.ID, Contract: periodcoverage.Contract, ConfigHash: periodcoverage.Hash(config), SourceHash: before, PayloadHash: periodcoverage.Hash([]byte(payload)), Payload: payload, CreatedAt: time.Now().UTC()})
}
