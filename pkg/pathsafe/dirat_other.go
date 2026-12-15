//go:build !darwin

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

package pathsafe

import "golang.org/x/sys/unix"

// Off darwin a stat carries no BSD file flags (uchg, uappnd), so the Unlock
// option has none to clear: these are the no-op halves of dirat_darwin.go.
// Modes are still unlocked (unlockDir), which is portable.

// clearLockFlags has no flags to clear off darwin.
func clearLockFlags(int, *unix.Stat_t) {}

// unlockFile has no flags to clear off darwin; a file is unlinked as it is.
func unlockFile(int, string, *unix.Stat_t) {}
