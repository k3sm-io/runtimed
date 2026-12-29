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
	"cmp"
	"slices"
	"sync"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"k3sm.io/apis/connect/wire"
	runtimev1 "k3sm.io/apis/runtime/v1"
)

// sessionStore is the shim's kept sessions by name. The zero value is empty.
type sessionStore struct {
	mu sync.Mutex
	m  map[string]*session
	// leaving are the forgotten sessions whose terminal is not released yet. They
	// count against the limit, so what they hold is bounded too.
	leaving []*session
	closed  bool
}

// open starts s and registers it, or refuses a taken name or a full container. It
// holds the lock across start, so a registered session is always a started one
// and shutdown misses none.
func (st *sessionStore) open(s *session, start func() error) error {
	name := s.opened.GetName()
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.closed {
		return errContainerExited
	}
	if _, ok := st.m[name]; ok {
		return status.Errorf(codes.AlreadyExists, "session: %q exists", name)
	}
	st.leaving = slices.DeleteFunc(st.leaving, (*session).isReleased)
	if n := len(st.m) + len(st.leaving); n >= wire.MaxSessionsPerContainer {
		return status.Errorf(codes.ResourceExhausted, "session: the container holds %d sessions, the most it may", n)
	}
	if err := start(); err != nil {
		return err
	}
	if st.m == nil {
		st.m = map[string]*session{}
	}
	st.m[name] = s
	return nil
}

var errContainerExited = status.Error(codes.FailedPrecondition, "session: the container has exited")

// remove forgets s.
func (st *sessionStore) remove(s *session) {
	st.mu.Lock()
	if name := s.opened.GetName(); st.m[name] == s {
		delete(st.m, name)
		if !s.isReleased() {
			st.leaving = append(st.leaving, s)
		}
	}
	st.mu.Unlock()
	s.forget()
}

// get returns the session called name, and refuses another instance than uid
// when that is set.
func (st *sessionStore) get(name, uid string) (*session, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	s := st.m[name]
	if s == nil {
		return nil, status.Errorf(codes.NotFound, "session: no session %q", name)
	}
	if uid != "" && uid != s.uid {
		return nil, status.Errorf(codes.FailedPrecondition, "session: %q is another instance", name)
	}
	return s, nil
}

// all returns the sessions ordered by name.
func (st *sessionStore) all() []*session {
	st.mu.Lock()
	defer st.mu.Unlock()
	out := make([]*session, 0, len(st.m))
	for _, s := range st.m {
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b *session) int { return cmp.Compare(a.opened.GetName(), b.opened.GetName()) })
	return out
}

// statuses reports every session, running and ended.
func (st *sessionStore) statuses() []*runtimev1.SessionStatus {
	var out []*runtimev1.SessionStatus
	for _, s := range st.all() {
		out = append(out, s.status())
	}
	return out
}

// shutdown refuses new sessions and ends every one held: the container is gone.
func (st *sessionStore) shutdown() {
	st.mu.Lock()
	st.closed = true
	st.mu.Unlock()
	var wg sync.WaitGroup
	for _, s := range st.all() {
		wg.Go(func() { s.end(endedWithContainer) })
	}
	wg.Wait()
}
