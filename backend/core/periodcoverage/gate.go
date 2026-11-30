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
	"context"
	"encoding/json"
	"fmt"
	"sync"
)

type gate struct {
	token chan struct{}
	users int
}

var gates = struct {
	sync.Mutex
	entries map[uint64]*gate
}{entries: make(map[uint64]*gate)}

// LockJira serializes tool/domain mutations for the same Jira connection,
// including ordinary runs and DirectRun in this backend process. Other Jira
// connections and plugins remain parallel. DevLake runs one backend per DB.
// Entries are reference-counted so deleted connections cannot leak lock memory.
func LockJira(ctx context.Context, plugin string, options map[string]interface{}) (func(), error) {
	if plugin != "jira" {
		return func() {}, nil
	}
	var target struct {
		ID uint64 `json:"connectionId"`
	}
	data, err := json.Marshal(options)
	if err != nil || json.Unmarshal(data, &target) != nil || target.ID == 0 {
		return nil, fmt.Errorf("invalid Jira connection identity")
	}
	gates.Lock()
	g := gates.entries[target.ID]
	if g == nil {
		g = &gate{token: make(chan struct{}, 1)}
		g.token <- struct{}{}
		gates.entries[target.ID] = g
	}
	g.users++
	gates.Unlock()
	drop := func() {
		gates.Lock()
		defer gates.Unlock()
		g.users--
		if g.users == 0 {
			delete(gates.entries, target.ID)
		}
	}
	select {
	case <-ctx.Done():
		drop()
		return nil, ctx.Err()
	case <-g.token:
		var once sync.Once
		return func() { once.Do(func() { g.token <- struct{}{}; drop() }) }, nil
	}
}
