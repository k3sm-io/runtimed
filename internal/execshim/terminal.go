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

import (
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	connectv1alpha1 "k3sm.io/apis/connect/v1alpha1"
	runtimev1 "k3sm.io/apis/runtime/v1"
)

// terminalType is the TERM a terminal session gets when the container sets none.
const terminalType = "xterm-256color"

// terminalPTY is a pty and the command on it.
type terminalPTY interface {
	// write, hangup and kill are sessionKind's.
	write(p []byte, deadline time.Time, keep func() bool) (int, error)
	hangup()
	kill()
	// resize sets the pty's size. It never blocks.
	resize(width, height uint16) error
}

// terminal is the terminal kind: a command on a pty. The size is the writer's; a
// client's own size is its attachment.kindData, a *runtimev1.TerminalSize.
type terminal struct {
	terminalPTY
	options *runtimev1.TerminalOptions // never changed
	size    *runtimev1.TerminalSize    // guarded by session.mu; replaced, never changed
}

// terminalOptions checks what a terminal session is opened with and returns it
// with the default size filled in.
func terminalOptions(o *runtimev1.TerminalOptions) (*runtimev1.TerminalOptions, error) {
	if len(o.GetCommand()) == 0 || o.GetCommand()[0] == "" {
		return nil, status.Error(codes.InvalidArgument, "session: a terminal needs a command")
	}
	if err := connectv1alpha1.CheckCommand(o.GetCommand()); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "session: %v", err)
	}
	size, err := checkSize(o.GetSize())
	if err != nil {
		return nil, err
	}
	if size == nil {
		size = &runtimev1.TerminalSize{Width: connectv1alpha1.DefaultColumns, Height: connectv1alpha1.DefaultRows}
	}
	o = proto.Clone(o).(*runtimev1.TerminalOptions)
	o.Size = size
	return o, nil
}

// checkSize returns s, nil for an unset or zero one, or an error for a size a
// terminal cannot have.
func checkSize(s *runtimev1.TerminalSize) (*runtimev1.TerminalSize, error) {
	w, h := s.GetWidth(), s.GetHeight()
	switch {
	case w == 0 && h == 0:
		return nil, nil
	case w == 0 || h == 0 || w > 1<<16-1 || h > 1<<16-1:
		return nil, status.Errorf(codes.InvalidArgument, "session: terminal size %d by %d", w, h)
	}
	return &runtimev1.TerminalSize{Width: w, Height: h}, nil
}

func (t *terminal) describe(st *runtimev1.SessionStatus) {
	st.Detail = &runtimev1.SessionStatus_Terminal{Terminal: &runtimev1.TerminalDetail{Options: t.options, Size: t.size}}
}

func (t *terminal) state() *runtimev1.AttachSessionResponse {
	return &runtimev1.AttachSessionResponse{KindFrame: &runtimev1.AttachSessionResponse_Terminal{Terminal: &runtimev1.TerminalFrame{
		Frame: &runtimev1.TerminalFrame_Resized{Resized: t.size},
	}}}
}

// frame records a client's size, and sets the terminal's to it when effective.
func (t *terminal) frame(a *attachment, req *runtimev1.AttachSessionRequest, effective bool) (bool, error) {
	size, err := checkSize(req.GetTerminal().GetResize())
	if err != nil || size == nil {
		return false, err
	}
	a.kindData = size
	return effective && t.setSize(size), nil
}

// seated gives the terminal its new writer's size.
func (t *terminal) seated(a *attachment) bool {
	size, ok := a.kindData.(*runtimev1.TerminalSize)
	return ok && t.setSize(size)
}

// setSize sets the terminal's size and reports whether that changed it.
func (t *terminal) setSize(size *runtimev1.TerminalSize) bool {
	if size.GetWidth() == t.size.GetWidth() && size.GetHeight() == t.size.GetHeight() {
		return false
	}
	if t.resize(uint16(size.GetWidth()), uint16(size.GetHeight())) != nil {
		return false // the terminal keeps the size it reports
	}
	t.size = size
	return true
}

// terminalEnv is env with TERM set.
func terminalEnv(env []string) []string {
	if slices.ContainsFunc(env, func(kv string) bool { return strings.HasPrefix(kv, "TERM=") }) {
		return env
	}
	return append(slices.Clone(env), "TERM="+terminalType)
}
