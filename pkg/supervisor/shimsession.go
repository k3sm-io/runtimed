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

package supervisor

import (
	"context"
	"os"
	"time"

	"google.golang.org/grpc/metadata"

	runtimev1 "k3sm.io/apis/runtime/v1"
	shimv1 "k3sm.io/apis/shim/v1"
)

const (
	// HandoffPtyMaster is the hand-off kind of a pty's master, so a slave can never
	// be claimed as one.
	HandoffPtyMaster byte = 'm'
	// ShimPtyMasterTokenKey is the gRPC metadata key an OpenSession call names its
	// handed-off pty master by. It names the slave by ShimPtyTokenKey.
	ShimPtyMasterTokenKey = "k3sm-pty-master-token"
	// ShimProgramKey is the gRPC metadata key under which OpenSession carries the
	// file to run for the command's first element, when the daemon resolved it to
	// another. The request keeps the command as the caller wrote it, because the
	// session's status shows it. The suffix lets the value be any bytes.
	ShimProgramKey = "k3sm-session-program-bin"
	// ShimSessionTimeout bounds OpenSession and EndSession; it covers the hangup
	// and the kill grace of an end.
	ShimSessionTimeout = 10 * time.Second
)

func init() { handoffKinds = append(handoffKinds, HandoffPtyMaster) }

// OpenTerminalSession starts a kept terminal session on the pty (master, slave)
// the caller opened, running program in place of the command's first element. The
// shim keeps its own copies of both ends, so the session does not depend on this
// process; the caller closes its own.
func (c *ShimConn) OpenTerminalSession(ctx context.Context, master, slave *os.File, program string, req *runtimev1.OpenSessionRequest) (*runtimev1.SessionStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, ShimSessionTimeout)
	defer cancel()
	mt, err := c.handoff(ctx, HandoffPtyMaster, master)
	if err != nil {
		return nil, err
	}
	st, err := c.handoff(ctx, HandoffPty, slave)
	if err != nil {
		return nil, err
	}
	resp, err := c.client.OpenSession(metadata.AppendToOutgoingContext(ctx,
		ShimPtyMasterTokenKey, mt, ShimPtyTokenKey, st, ShimProgramKey, program), req)
	return resp.GetStatus(), err
}

// AttachSession opens a client's stream to a kept session; the caller sends the
// start frame.
func (c *ShimConn) AttachSession(ctx context.Context) (shimv1.ContainerShim_AttachSessionClient, error) {
	return c.client.AttachSession(ctx)
}

// EndSession ends a kept session and returns it as it ended.
func (c *ShimConn) EndSession(ctx context.Context, req *runtimev1.EndSessionRequest) (*runtimev1.SessionStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, ShimSessionTimeout)
	defer cancel()
	resp, err := c.client.EndSession(ctx, req)
	return resp.GetStatus(), err
}
