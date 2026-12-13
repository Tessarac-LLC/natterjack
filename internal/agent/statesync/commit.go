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
	// Existing is the flows conntrack already had with the same binding:
	// a second commit's, or one a peer's earlier sync had made.
	Existing int
	// Replaced is the flows conntrack had with another binding that was
	// not assured, replaced with the synced one (see Committer.Commit).
	Replaced int
	// Conflict is the flows conntrack had with another binding that was
	// assured, and those whose translated tuple another flow holds: either
	// way the synced flow cannot have its binding here, and its next
	// packets are not the flow its server knows.
	Conflict int
	// Refused is the flows outside the policy, or past its bound.
	Refused int
	// Failed is the flows conntrack refused, or whose answer was lost.
	Failed int
	// Errors counts the refusals and failures by error.
	Errors map[string]int
}
