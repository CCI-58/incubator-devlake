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
	"strconv"

	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/models/domainlayer/ticket"
	"github.com/apache/incubator-devlake/core/plugin"
	"github.com/apache/incubator-devlake/helpers/pluginhelper/api"
	"github.com/apache/incubator-devlake/plugins/jira/models"
	"github.com/apache/incubator-devlake/plugins/jira/tasks/apiv2models"
)

// Period extraction consumes the real request-local raw table using the same
// transformation as normal Jira collection. It never upserts shared tool rows.
// Partial work is memory-only; a failed/restarted task cannot change ownership
// of rows subsequently cleaned by a normal FULL collection.
func extractPeriodIssues(ctx plugin.SubTaskContext, data *JiraTaskData, mappings *typeMappings, fields map[string]struct{}) errors.Error {
	data.periodExtractedReady = false
	data.periodConvertedReady = false
	data.periodExtracted = nil
	data.periodConverted = nil
	if data.PeriodAudit == nil {
		return errors.Default.New("Period acquisition required")
	}
	if _, err := data.PeriodAudit.fingerprint(); err != nil {
		return errors.Convert(err)
	}
	params, err := json.Marshal(issueRawParams(data))
	if err != nil {
		return errors.Convert(err)
	}
	db := ctx.GetDal()
	cursor, e := db.Cursor(dal.From("_raw_jira_api_issues"), dal.Where("params = ?", string(params)), dal.Orderby("id ASC"))
	if e != nil {
		return e
	}
	defer cursor.Close()
	seen := make(map[string]bool)
	bytes := 0
	var extracted []*models.JiraIssue
	for cursor.Next() {
		if e := ctx.GetContext().Err(); e != nil {
			return errors.Convert(e)
		}
		var raw api.RawData
		if e := db.Fetch(cursor, &raw); e != nil {
			return e
		}
		bytes += len(raw.Data)
		if bytes > 32*1024*1024 {
			return errors.Default.New("Period source payload limit exceeded")
		}
		var input apiv2models.Issue
		if e := json.Unmarshal(raw.Data, &input); e != nil {
			return errors.Convert(e)
		}
		outputs, e := extractIssues(data, mappings, &input, &raw, fields)
		if e != nil {
			return e
		}
		found := false
		for _, output := range outputs {
			issue, ok := output.(*models.JiraIssue)
			if !ok {
				continue
			}
			id := strconv.FormatUint(issue.IssueId, 10)
			if seen[id] || data.PeriodAudit.issues[id] == "" || issue.ConnectionId != data.Options.ConnectionId {
				return errors.Default.New("Period extracted identity mismatch")
			}
			seen[id] = true
			found = true
			extracted = append(extracted, issue)
		}
		if !found {
			return errors.Default.New("Period issue extraction incomplete")
		}
	}
	if e := cursor.Err(); e != nil {
		return errors.Convert(e)
	}
	if len(extracted) != data.PeriodAudit.total {
		return errors.Default.New("Period issue extraction incomplete")
	}
	data.periodExtracted = extracted
	data.periodExtractedReady = true
	return nil
}

func convertPeriodIssues(data *JiraTaskData, mappings *typeMappings) errors.Error {
	data.periodConvertedReady = false
	data.periodConverted = nil
	if !data.periodExtractedReady {
		return errors.Default.New("Period issue extraction required")
	}
	converted := make([]ticket.Issue, 0, len(data.periodExtracted))
	convert := newIssueConverter(data, mappings)
	for _, issue := range data.periodExtracted {
		outputs, err := convert(issue)
		if err != nil {
			return err
		}
		found := false
		for _, output := range outputs {
			if fact, ok := output.(*ticket.Issue); ok {
				converted = append(converted, *fact)
				found = true
			}
		}
		if !found {
			return errors.Default.New(fmt.Sprintf("Missing period conversion for %d", issue.IssueId))
		}
	}
	data.periodConverted = converted
	data.periodConvertedReady = true
	return nil
}
