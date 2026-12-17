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
	"strings"

	"github.com/apache/incubator-devlake/core/context"
	"github.com/apache/incubator-devlake/core/dal"
	"github.com/apache/incubator-devlake/core/errors"
	"github.com/apache/incubator-devlake/core/plugin"
)

type addGithubJobRunIndex struct{}

var _ plugin.MigrationScript = (*addGithubJobRunIndex)(nil)

func (*addGithubJobRunIndex) Version() uint64 { return 20261217000000 }
func (*addGithubJobRunIndex) Name() string    { return "index GitHub Jobs replacement by run" }
func (*addGithubJobRunIndex) Up(res context.BasicRes) errors.Error {
	db := res.GetDal()
	const create = "CREATE INDEX idx_github_jobs_run ON _tool_github_jobs (connection_id, repo_id, run_id)"
	switch db.Dialect() {
	case "mysql":
		// Allow the same index to be installed online before the next application
		// rollout. Do not alter job rows, existing keys, or publication semantics.
		var columns []string
		if err := db.Pluck("column_name", &columns,
			dal.From("information_schema.statistics"),
			dal.Where("table_schema=DATABASE() AND table_name=? AND index_name=?", "_tool_github_jobs", "idx_github_jobs_run"),
			dal.Orderby("seq_in_index")); err != nil {
			return err
		}
		if len(columns) > 0 {
			if strings.Join(columns, ",") != "connection_id,repo_id,run_id" {
				return errors.BadInput.New("existing GitHub Jobs run index has unexpected columns")
			}
			return nil
		}
		return db.Exec(create)
	case "postgres":
		return db.Exec("CREATE INDEX IF NOT EXISTS idx_github_jobs_run ON _tool_github_jobs (connection_id, repo_id, run_id)")
	default:
		return errors.BadInput.New("unsupported database for GitHub Jobs run index")
	}
}
