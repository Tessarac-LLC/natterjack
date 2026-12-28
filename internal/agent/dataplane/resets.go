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

package dataplane

import "sync/atomic"

var resetsRecorded, resetsDropped atomic.Uint64

// ResetsRecorded is how many flushed TCP connections the agent recorded
// to be reset at their next packet, since it started.
func ResetsRecorded() uint64 { return resetsRecorded.Load() }

// ResetsDropped is how many flushed TCP connections the agent could not
// record (its set full, or the kernel refused): those time out as before.
func ResetsDropped() uint64 { return resetsDropped.Load() }
