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
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func TestPersistentMissingIsNotSuccessAndDoesNotCountSameRequest(t *testing.T) {
	s, err := (GapSchedule{}).ObserveUnavailable("credential-generation-a", "request-a", observed)
	require.NoError(t, err)
	require.False(t, s.Due(observed))
	require.True(t, s.Due(observed.Add(time.Hour)))
	repeated, err := s.ObserveUnavailable("credential-generation-a", "request-a", observed.Add(time.Hour))
	require.NoError(t, err)
	require.Equal(t, s, repeated)
	s, err = s.ObserveUnavailable("credential-generation-a", "request-b", observed.Add(12*time.Hour))
	require.NoError(t, err)
	require.False(t, s.Persistent)
	s, err = s.ObserveUnavailable("credential-generation-a", "request-c", observed.Add(24*time.Hour))
	require.NoError(t, err)
	require.True(t, s.Persistent)
	require.False(t, s.Due(observed.Add(2*24*time.Hour)))
	require.True(t, s.Due(observed.Add(8*24*time.Hour)))
	recheck := s.Recheck(observed.Add(2 * 24 * time.Hour))
	require.True(t, recheck.Due(observed.Add(2*24*time.Hour)))
	require.True(t, recheck.Persistent, "UI recheck must not clear missing evidence")
	require.Equal(t, s.FirstUnavailable, recheck.FirstUnavailable)
	require.Equal(t, 3, recheck.UnavailableCount)
}

func TestPrincipalChangeAndStaleObservationCannotExtendMissingHistory(t *testing.T) {
	s, err := (GapSchedule{}).ObserveUnavailable("principal-a", "request-a", observed)
	require.NoError(t, err)
	s, err = s.ObserveUnavailable("principal-b", "request-b", observed.Add(48*time.Hour))
	require.NoError(t, err)
	require.Equal(t, 1, s.UnavailableCount)
	require.Equal(t, observed.Add(48*time.Hour), *s.FirstUnavailable)
	require.False(t, s.Persistent)
	unchanged, err := s.ObserveUnavailable("principal-b", "request-c", observed)
	require.Error(t, err)
	require.Equal(t, s, unchanged)
}
