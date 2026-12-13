/*
Copyright 2026 Tessarac, LLC.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package statesync

// CommitResult counts what a takeover did with the cached flows.
type CommitResult struct {
	// Created is the flows written to conntrack.
	Created int
	// Existing is the flows conntrack already had, or whose translated
	// tuple another entry holds.
	Existing int
	// Failed is the flows conntrack refused, or whose answer was lost.
	Failed int
	// Errors counts the failures by error.
	Errors map[string]int
}
