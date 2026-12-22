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

// scrollback keeps the last limit bytes of a terminal's output, each named by
// its offset, the number of output bytes written before it. Any number of
// readers copy from it at their own offsets; a write drops the oldest bytes past
// the limit, so first is also the count of bytes dropped.
//
// The byte at offset o lives at buf[o%limit]. buf grows by append until it
// reaches limit, so an idle terminal holds little.
//
// It is not safe for concurrent use; terminal guards it.
type scrollback struct {
	limit       uint64
	buf         []byte
	first, next uint64
}

// write appends p.
func (s *scrollback) write(p []byte) {
	if skip := len(p) - int(s.limit); skip > 0 {
		// p alone overfills the buffer: its head is never kept.
		s.next += uint64(skip)
		p = p[skip:]
		if uint64(len(s.buf)) < s.limit {
			s.buf = make([]byte, s.limit)
		}
	}
	for len(p) > 0 {
		at := s.next % s.limit
		n := min(uint64(len(p)), s.limit-at)
		if at == uint64(len(s.buf)) {
			s.buf = append(s.buf, p[:n]...)
		} else {
			copy(s.buf[at:], p[:n])
		}
		s.next += n
		p = p[n:]
	}
	if s.next > s.limit {
		s.first = max(s.first, s.next-s.limit)
	}
}

// read returns a copy of up to most bytes from offset off, which must lie in
// [first, next].
func (s *scrollback) read(off uint64, most int) []byte {
	n := min(uint64(most), s.next-off)
	out := make([]byte, 0, n)
	for n > 0 {
		at := off % s.limit
		k := min(n, uint64(len(s.buf))-at)
		out = append(out, s.buf[at:at+k]...)
		off += k
		n -= k
	}
	return out
}
