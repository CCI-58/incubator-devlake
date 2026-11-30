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
package models

import "time"

type PeriodRequest struct {
	RequestID    string    `gorm:"primaryKey;type:varchar(36)"`
	Instance     string    `gorm:"type:varchar(36);not null"`
	Revision     string    `gorm:"type:varchar(36);not null"`
	BlueprintID  uint64    `gorm:"not null;index"`
	ConnectionID uint64    `gorm:"not null"`
	BoardID      uint64    `gorm:"not null"`
	From         time.Time `gorm:"not null"`
	Until        time.Time `gorm:"not null"`
	PipelineID   uint64    `gorm:"not null;index"`
	CreatedAt    time.Time `gorm:"not null"`
}

func (PeriodRequest) TableName() string { return "_devlake_cci_period_requests" }

type PeriodSnapshot struct {
	RequestID   string    `gorm:"primaryKey;type:varchar(36)"`
	EvidenceID  string    `gorm:"type:varchar(36);uniqueIndex;not null"`
	PipelineID  uint64    `gorm:"not null;index"`
	TaskID      uint64    `gorm:"not null"`
	Contract    string    `gorm:"type:varchar(100);not null"`
	ConfigHash  string    `gorm:"type:varchar(64);not null"`
	SourceHash  string    `gorm:"type:varchar(64);not null"`
	PayloadHash string    `gorm:"type:varchar(64);not null"`
	Payload     string    `gorm:"type:longtext;not null"`
	CreatedAt   time.Time `gorm:"not null"`
}

func (PeriodSnapshot) TableName() string { return "_devlake_cci_period_snapshots" }
