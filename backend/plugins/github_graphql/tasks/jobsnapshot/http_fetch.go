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

package jobsnapshot

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
)

// ErrProbeBudget preserves the durable candidate. Authentication, transport,
// schema and identity errors must not be mistaken for this resumable condition.
var ErrProbeBudget = errors.New("GitHub reprobe budget exhausted")

// NewBudgetedFetch shares the exact authenticated HTTP transport used by the
// GraphQL client. reserve must call the durable connection/request budget for
// EACH HTTP attempt, including repository/permission checks and retried pages.
// It never follows redirects (even same-origin); a redirect must be reconciled
// through the numeric repository lookup, not forwarded with credentials.
// No retry is hidden here: a caller retry enters reserve again.
func NewBudgetedFetch(endpoint string, client *http.Client, timeout time.Duration,
	reserve func(context.Context) (bool, error),
) (Fetch, error) {
	base, err := url.Parse(endpoint)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" || base.RawPath != "" || client == nil || reserve == nil || timeout <= 0 {
		return nil, fmt.Errorf("invalid GitHub REST fetch configuration")
	}
	if path.Clean(base.Path) != strings.TrimRight(base.Path, "/") && base.Path != "" && base.Path != "/" {
		return nil, fmt.Errorf("invalid GitHub REST API base path")
	}
	configured := *client
	configured.Timeout = timeout
	configured.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return func(ctx context.Context, relative string, query url.Values) (int, []byte, error) {
		if ctx == nil {
			return 0, nil, fmt.Errorf("missing GitHub fetch context")
		}
		if err := ctx.Err(); err != nil {
			return 0, nil, err
		}
		parsed, err := url.Parse(relative)
		if err != nil || relative == "" || parsed.IsAbs() || parsed.Host != "" || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.Fragment != "" || strings.HasPrefix(relative, "/") || path.Clean(relative) != relative {
			return 0, nil, fmt.Errorf("invalid relative GitHub REST path")
		}
		for _, segment := range strings.Split(parsed.Path, "/") {
			if segment == ".." || segment == "." {
				return 0, nil, fmt.Errorf("invalid relative GitHub REST path")
			}
		}
		target := *base
		target.Path = strings.TrimRight(base.Path, "/") + "/" + parsed.Path
		target.RawQuery = query.Encode()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
		if err != nil {
			return 0, nil, fmt.Errorf("invalid GitHub REST request")
		}
		request.Header.Set("Accept", "application/vnd.github+json")
		request.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		allowed, err := reserve(ctx)
		if err != nil {
			return 0, nil, err
		}
		if !allowed {
			return 0, nil, ErrProbeBudget
		}
		if err := ctx.Err(); err != nil {
			return 0, nil, err
		}
		response, err := configured.Do(request)
		if err != nil {
			// *url.Error can contain credentials embedded in a configured proxy.
			// Preserve cancellation classification without returning raw transport
			// URLs or response bodies into collection logs.
			if ctx.Err() != nil {
				return 0, nil, ctx.Err()
			}
			return 0, nil, fmt.Errorf("GitHub REST transport failed")
		}
		defer response.Body.Close()
		const maxBody = 32 * 1024 * 1024
		body, err := io.ReadAll(io.LimitReader(response.Body, maxBody+1))
		if err != nil {
			return response.StatusCode, nil, fmt.Errorf("GitHub REST response read failed")
		}
		if len(body) > maxBody {
			return response.StatusCode, nil, fmt.Errorf("GitHub REST response exceeds limit")
		}
		return response.StatusCode, body, nil
	}, nil
}
