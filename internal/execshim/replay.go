//go:build k3sm_flag_pod_connect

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

package execshim

// replayRing keeps the last limit bytes of a session's output, each named by its
// offset, the number of output bytes written before it. Any number of readers
// copy from it at their own offsets; a write drops the oldest bytes past the
// limit, so first is also the count of bytes dropped.
//
// The byte at offset o lives at buf[o%limit]. buf grows by append until it
// reaches limit, so an idle session holds little. It is memory only: the output
// may hold secrets a program printed, so it never reaches a log or a file.
//
// It is not safe for concurrent use; session guards it.
type replayRing struct {
	limit       uint64
	buf         []byte
	first, next uint64
}

// write appends p.
func (r *replayRing) write(p []byte) {
	if skip := len(p) - int(r.limit); skip > 0 {
		// p alone overfills the buffer: its head is never kept.
		r.next += uint64(skip)
		p = p[skip:]
		if uint64(len(r.buf)) < r.limit {
			r.buf = make([]byte, r.limit)
		}
	}
	for len(p) > 0 {
		at := r.next % r.limit
		n := min(uint64(len(p)), r.limit-at)
		if at == uint64(len(r.buf)) {
			r.buf = append(r.buf, p[:n]...)
		} else {
			copy(r.buf[at:], p[:n])
		}
		r.next += n
		p = p[n:]
	}
	if r.next > r.limit {
		r.first = max(r.first, r.next-r.limit)
	}
}

// read returns a copy of up to most bytes from offset off, which must lie in
// [first, next].
func (r *replayRing) read(off uint64, most int) []byte {
	n := min(uint64(most), r.next-off)
	out := make([]byte, 0, n)
	for n > 0 {
		at := off % r.limit
		k := min(n, uint64(len(r.buf))-at)
		out = append(out, r.buf[at:at+k]...)
		off += k
		n -= k
	}
	return out
}
