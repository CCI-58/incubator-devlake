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

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// GraphqlDataError is transport evidence, not a classification based on message text.
// Path components remain raw JSON so aliases and array indices cannot be confused.
type GraphqlDataError struct {
	NodeNull   bool              `json:"-"`
	Message    string            `json:"message"`
	Type       string            `json:"type"`
	Path       []json.RawMessage `json:"path"`
	Extensions struct {
		Code string `json:"code"`
	} `json:"extensions"`
}

type graphqlMetadataKey struct{}
type graphqlMetadata struct {
	captured bool
	errors   []GraphqlDataError
}

// GraphqlMetadataTransport reads only requests explicitly marked by QueryWithMetadata.
// Ordinary queries keep their original transport/body behavior. The response body
// is restored byte-for-byte for the existing GraphQL decoder. No global "last error"
// slot is used: periodic rate queries cannot overwrite another request's evidence.
type GraphqlMetadataTransport struct{ Base http.RoundTripper }

func (t GraphqlMetadataTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	response, err := base.RoundTrip(req)
	if err != nil {
		return response, err
	}
	capture, ok := req.Context().Value(graphqlMetadataKey{}).(*graphqlMetadata)
	if !ok || response.StatusCode != http.StatusOK {
		return response, nil
	}
	const limit = 32 * 1024 * 1024
	body, readErr := io.ReadAll(io.LimitReader(response.Body, limit+1))
	closeErr := response.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if len(body) > limit {
		return nil, fmt.Errorf("GraphQL response exceeds metadata limit")
	}
	var envelope struct {
		Errors []GraphqlDataError         `json:"errors"`
		Data   map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, fmt.Errorf("invalid GraphQL response envelope")
	}
	for i := range envelope.Errors {
		e := &envelope.Errors[i]
		var alias string
		if len(e.Path) == 1 && json.Unmarshal(e.Path[0], &alias) == nil {
			e.NodeNull = bytes.Equal(bytes.TrimSpace(envelope.Data[alias]), []byte("null"))
		}
	}
	capture.errors, capture.captured = envelope.Errors, true
	response.Body = io.NopCloser(bytes.NewReader(body))
	return response, nil
}
