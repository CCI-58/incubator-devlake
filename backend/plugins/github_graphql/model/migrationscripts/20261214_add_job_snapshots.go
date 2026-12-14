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

package migrationscripts

import (
	"github.com/apache/incubator-devlake/core/context"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/plugin"
	"github.com/apache/incubator-devlake/plugins/github_graphql/tasks/jobsnapshot"
)

type addJobSnapshots struct{}

var _ plugin.MigrationScript = (*addJobSnapshots)(nil)

func (*addJobSnapshots) Version() uint64 { return 20261214090000 }
func (*addJobSnapshots) Name() string {
	return "add non-destructive GitHub job snapshots and reprobe budget"
}
func (*addJobSnapshots) Up(res context.BasicRes) errors.Error {
	for _, table := range []interface{}{&jobsnapshot.Record{}, &jobsnapshot.ReprobeBudget{}, &jobsnapshot.ReprobeRequestUsage{}} {
		if err := res.GetDal().AutoMigrate(table); err != nil {
			return err
		}
	}
	return nil
}
