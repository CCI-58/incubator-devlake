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
package periodcoverage

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

// IssueFacts has no source payload, credentials or descriptions. Every entry is
// the result of the actual Jira extractor/converter for one immutable request.
type IssueFacts struct {
	ID          string     `json:"id"`
	Type        string     `json:"type"`
	Status      string     `json:"status"`
	Resolved    *time.Time `json:"resolved"`
	LeadMinutes *uint      `json:"leadMinutes"`
}
type Snapshot struct {
	Type     string       `json:"type"`
	Contract string       `json:"contract"`
	Request  Request      `json:"request"`
	Issues   []IssueFacts `json:"issues"`
}

func Hash(data []byte) string { v := sha256.Sum256(data); return hex.EncodeToString(v[:]) }
func EncodeSnapshot(request Request, issues []IssueFacts) (string, error) {
	if err := request.Validate(time.Now()); err != nil {
		return "", err
	}
	if len(issues) > 100000 {
		return "", fmt.Errorf("period snapshot limit exceeded")
	}
	sort.Slice(issues, func(i, j int) bool { return issues[i].ID < issues[j].ID })
	for i, f := range issues {
		if f.ID == "" || (i > 0 && issues[i-1].ID == f.ID) || f.Type == "" || f.Status == "" {
			return "", fmt.Errorf("invalid period issue facts")
		}
		if f.Resolved != nil && f.LeadMinutes == nil {
			return "", fmt.Errorf("missing issue lead time")
		}
	}
	if issues == nil {
		issues = []IssueFacts{}
	}
	data, err := json.Marshal(Snapshot{Type: EvidenceType, Contract: Contract, Request: request, Issues: issues})
	if err != nil || len(data) > 32*1024*1024 {
		return "", fmt.Errorf("invalid period snapshot")
	}
	return string(data), nil
}
