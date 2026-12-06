//go:build !(darwin && cgo)

/*
Copyright The k3sm Authors.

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

package supervisor

// PhysFootprinter off darwin/cgo is a non-functional stub so the package builds
// for linux CI; production runs on darwin (proc_pid_rusage is a darwin SPI).
type PhysFootprinter struct{}

var (
	_ Footprinter = PhysFootprinter{}
	_ RUsager     = PhysFootprinter{}
)

// Footprint is unsupported off darwin/cgo.
func (PhysFootprinter) Footprint(int) (uint64, error) { return 0, errUnsupported }

// RUsage is unsupported off darwin/cgo.
func (PhysFootprinter) RUsage(int) (RUsage, error) { return RUsage{}, errUnsupported }

// ProcStartAbstime is unavailable off darwin/cgo: ok is always false, so a
// caller falls back to the wall-clock start time.
func ProcStartAbstime(int) (start uint64, ok bool) { return 0, false }

// AbstimeNow is unavailable off darwin/cgo and reports zero, which callers
// read as "no monotonic cutoff".
func AbstimeNow() uint64 { return 0 }
