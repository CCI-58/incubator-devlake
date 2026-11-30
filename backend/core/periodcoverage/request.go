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

// Package collectionjournal records immutable execution observations. It does not
// assert API pagination completeness, domain-event coverage, or snapshot consistency.
// Package periodcoverage defines the Jira issue-period producer contract.
// A successful pipeline alone is never a period evidence certificate.
package periodcoverage

import (
	"encoding/json"
	"fmt"
	"regexp"
	"time"
)

const Protocol = 1
const EvidenceType = "PERIOD_COVERAGE_V1"
const Contract = "jira.issue_lead_time/period-v1"
const Option = "cciPeriodRequest"

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Request is immutable across admission, execution and receipt resolution.
// Until is exclusive; continuous requests are resolved to a finite bound by CCI.
type Request struct {
	ID         string    `json:"request"`
	Instance   string    `json:"instance"`
	Revision   string    `json:"revision"`
	Blueprint  uint64    `json:"blueprintId"`
	Connection uint64    `json:"connectionId"`
	Board      uint64    `json:"boardId"`
	From       time.Time `json:"from"`
	Until      time.Time `json:"until"`
}

func (r Request) Validate(now time.Time) error {
	if !uuidPattern.MatchString(r.ID) || !uuidPattern.MatchString(r.Instance) || !uuidPattern.MatchString(r.Revision) || r.Blueprint == 0 || r.Connection == 0 || r.Board == 0 {
		return fmt.Errorf("invalid period request identity")
	}
	if r.From.Before(time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC)) || !r.From.Before(r.Until) || r.Until.After(now) || r.Until.Sub(r.From) > 366*24*time.Hour {
		return fmt.Errorf("invalid period request window")
	}
	if !r.From.Equal(r.From.UTC().Truncate(24*time.Hour)) || !r.Until.Equal(r.Until.UTC().Truncate(24*time.Hour)) {
		return fmt.Errorf("period boundaries must be UTC midnight")
	}
	return nil
}

func Decode(options map[string]interface{}) (*Request, error) {
	raw, ok := options[Option]
	if !ok {
		return nil, nil
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid period request")
	}
	var r Request
	if json.Unmarshal(data, &r) != nil {
		return nil, fmt.Errorf("invalid period request")
	}
	if err = r.Validate(time.Now()); err != nil {
		return nil, err
	}
	// Validate the actual task targets, not just the nested claimed identity.
	var target struct {
		Connection uint64 `json:"connectionId"`
		Board      uint64 `json:"boardId"`
	}
	data, err = json.Marshal(options)
	if err != nil || json.Unmarshal(data, &target) != nil || target.Connection != r.Connection || target.Board != r.Board {
		return nil, fmt.Errorf("period task target mismatch")
	}
	return &r, nil
}

// These stages are the complete Jira1800 producer. Labels, comments and unrelated
// collectors must not be required to certify a single issue lead-time metric.
var JiraSubtasks = []string{
	"collectIssuleField", "extractIssueFields", "collectBoardFilterBegin",
	"collectStatus", "extractStatus", "collectIssueTypes", "extractIssueType",
	"collectIssues", "extractIssues", "convertBoard", "convertIssues",
	"collectBoardFilterEnd", "captureIssuePeriod",
}
