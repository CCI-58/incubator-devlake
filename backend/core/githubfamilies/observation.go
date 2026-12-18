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

package githubfamilies

import "time"

// Observation freezes the collector's outcome. It is NOT terminal pipeline
// or metric coverage proof: the consumer must additionally verify receipt/task
// termination, writer drain, journal success, configuration and scope generation.
// Payloads are run/Jobs metadata only; raw Jobs and credentials are not copied.
type Observation struct {
	Task         uint64 `gorm:"primaryKey;autoIncrement:false"`
	Instance     string `gorm:"type:varchar(36)"`
	Request      string `gorm:"type:varchar(36);index"`
	Pipeline     uint64
	Connection   uint64
	RepositoryID int64
	Generation   uint64
	Payload      string `gorm:"type:longtext"`
	Hash         string `gorm:"type:varchar(64)"`
	RecordedAt   time.Time
}

func (Observation) TableName() string { return "_tool_github_family_observations" }

type ObservationPayload struct {
	Recovery         *RecoverySummary `json:"recovery,omitempty"`
	Version          int              `json:"version"`
	Instance         string           `json:"instance"`
	Request          string           `json:"request"`
	Pipeline         uint64           `json:"pipeline"`
	Task             uint64           `json:"task"`
	Connection       uint64           `json:"connection"`
	RepositoryID     int64            `json:"repositoryId"`
	OptionsHash      string           `json:"optionsHash"`
	Generation       uint64           `json:"generation"`
	FullSync         bool             `json:"fullSync"`
	RequestedSince   *time.Time       `json:"requestedSince"`
	From             time.Time        `json:"from"`
	Until            time.Time        `json:"until"`
	ListingDigest    string           `json:"listingDigest"`
	Listed           int64            `json:"listed"`
	Selected         int64            `json:"selected"`
	UnknownDateCount int64            `json:"unknownDateCount"`
	Unconfirmed      int64            `json:"unconfirmed"`
	PlannedSubtasks  []string         `json:"plannedSubtasks"`
}

// RecoverySummary is fixed with the task outcome, not reconstructed from the
// mutable current queue. Request counts are reservations (never refunded).
type RecoverySummary struct {
	DependencyVersion  int              `json:"dependencyVersion"`
	DependencyCount    int64            `json:"dependencyCount"`
	DependencyHash     string           `json:"dependencyHash"`
	Version            int              `json:"version"`
	ReservedRequests   int64            `json:"reservedRequests"`
	AdditionalRequests int              `json:"additionalRequests"`
	Deadline           *time.Time       `json:"deadline,omitempty"`
	Reasons            map[string]int64 `json:"reasons"`
}
