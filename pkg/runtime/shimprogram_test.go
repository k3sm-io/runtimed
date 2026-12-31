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

package runtime

import (
	"strings"
	"testing"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// TestShimProgramQuotesAndBounds pins how the shim condition names a program its
// pod chose the bytes of: quoted to printable ASCII and cut at 128 bytes, so a
// hostile command[0] or image reference cannot forge a line, end the quoting,
// or leave half a rune in an Event.
func TestShimProgramQuotesAndBounds(t *testing.T) {
	texts := []struct {
		name, in, want string
	}{
		{"plain", "/usr/bin/python3", `"/usr/bin/python3"`},
		{"control bytes and a second line", "a\x00\x1b[2J\r\nforged: line\x7f", `"a\x00\x1b[2J\r\nforged: line\x7f"`},
		{"quotes and a backslash", `a" (forged) "\b`, `"a\" (forged) \"\\b"`},
		{"bidi override and line separator", "a\u202eb\u2028c", `"a\u202eb\u2028c"`},
		{"invalid UTF-8", "a\xffb", `"a\xffb"`},
		{"exactly the bound", strings.Repeat("a", 128), `"` + strings.Repeat("a", 128) + `"`},
		{"one byte over the bound", strings.Repeat("a", 129), `"` + strings.Repeat("a", 128) + `"...`},
		{"a rune straddling the cut", strings.Repeat("a", 127) + "\u00e9tail", `"` + strings.Repeat("a", 127) + `\xc3"...`},
		{"a quote as the last byte kept", strings.Repeat("a", 127) + `"tail`, `"` + strings.Repeat("a", 127) + `\""...`},
	}
	sources := []struct {
		name, prefix string
		container    func(text string) *runtimev1.Container
	}{
		{"command", "", func(text string) *runtimev1.Container {
			return &runtimev1.Container{Image: "unused", Command: []string{text, "arg"}}
		}},
		{"image", "image ", func(text string) *runtimev1.Container {
			return &runtimev1.Container{Image: text}
		}},
	}
	for _, src := range sources {
		for _, tc := range texts {
			t.Run(src.name+"/"+tc.name, func(t *testing.T) {
				got := shimProgram(src.container(tc.in))
				if want := src.prefix + tc.want; got != want {
					t.Errorf("shimProgram = %q, want %q", got, want)
				}
				for i := 0; i < len(got); i++ {
					if got[i] < 0x20 || got[i] > 0x7e {
						t.Fatalf("shimProgram = %q carries byte %#x, outside printable ASCII", got, got[i])
					}
				}
			})
		}
	}
}
