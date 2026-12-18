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

import "fmt"

// Frozen dependency envelope; zero bounds mean unknown. Only a current listed
// parent may establish bounds. Old Run bodies and a 404 never do so.
type Dependency struct {
	Task          uint64 `gorm:"primaryKey;autoIncrement:false"`
	Run           int64  `gorm:"primaryKey;autoIncrement:false"`
	Complete      bool
	Generation    uint64
	CreatedMicros int64
	ClosedMicros  int64
}

func (Dependency) TableName() string { return "_tool_github_recovery_dependencies" }
func (d Dependency) Canonical() string {
	complete := 0
	if d.Complete {
		complete = 1
	}
	return fmt.Sprintf("%d:%d:%d:%d:%d\n", d.Run, complete, d.Generation, d.CreatedMicros, d.ClosedMicros)
}
