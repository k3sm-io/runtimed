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

package files

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"k3sm.io/runtimed/pkg/image"
)

// ReclaimPrefix cannot start a pod ID. Older runtimes therefore see an
// invalid ID and can neither stop the real pod nor remove its directory.
const ReclaimPrefix = "reclaim:"

// ReclaimGrace is the minimum age of a directory eligible for removal.
const ReclaimGrace = time.Hour

func podRoot(uid string, st *unix.Stat_t) PodRoot {
	return PodRoot{UID: uid, ModTime: time.Unix(st.Mtim.Unix()).UTC(), Changed: time.Unix(st.Ctim.Unix()).UTC(), Device: uint64(st.Dev), Inode: uint64(st.Ino)}
}

// ReclaimID binds a DeletePod request to this observed directory. It never
// names a live pod, even if the receiving daemon predates reclaim.
func (p PodRoot) ReclaimID() string {
	return fmt.Sprintf("%s%s:%d:%d:%d:%d", ReclaimPrefix, p.UID, p.Device, p.Inode, p.Changed.UnixNano(), p.Bytes)
}

// CheckReclaim compares the runtime's descriptor-relative stat to the
// scanner observation and returns the logical byte allowance.
func CheckReclaim(id image.PodID, st *unix.Stat_t, token string, now time.Time) (int64, bool) {
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return 0, false
	}
	_, rest, ok := strings.Cut(token, ":")
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(rest[strings.LastIndexByte(rest, ':')+1:], 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	p := podRoot(id.String(), st)
	p.Bytes = n
	return n, p.ReclaimID() == token && now.Sub(p.Changed) >= ReclaimGrace
}
