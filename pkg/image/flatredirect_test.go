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

package image

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// TestFlatTransportRedirectOffHostGetsNoDialNoCredential pins that a redirect
// off the flat registry is not followed, for a manifest and for a blob: the
// endpoint transport refuses the dial, so the target sees no connection and no
// credential.
//
// The target is spelled "localhost", not 127.0.0.1: go-containerregistry
// refuses a redirect to a loopback IP literal by itself, and the manifest row
// would then pass without reaching the transport's guard.
func TestFlatTransportRedirectOffHostGetsNoDialNoCredential(t *testing.T) {
	const (
		user = "u"
		pass = "secret-pw"
		ref  = flatHost + "/team/app:v1"
	)
	cred := &RegistryCredential{Username: user, Password: pass}

	for _, tc := range []struct {
		name string
		// path is the registry path the row must have been redirected from.
		path string
		get  func(ctx context.Context, ep RegistryEndpoint, tr *http.Transport) error
	}{
		{
			name: "manifest",
			path: "/v2/team/app/manifests/v1",
			get: func(ctx context.Context, ep RegistryEndpoint, tr *http.Transport) error {
				_, err := endpointFetchOver(flatHost, ep, tr)(ctx, ref, cred, nativePolicy())
				return err
			},
		},
		{
			name: "blob",
			path: "/v2/team/app/blobs/sha256:" + zeroHex,
			get: func(ctx context.Context, ep RegistryEndpoint, tr *http.Transport) error {
				src, err := endpointBlobSource(flatHost, ep, tr)(ref, cred)
				if err != nil {
					return err
				}
				body, _, err := src.Registry.Blob(ctx, src.Ref, src.Credential, "sha256:"+zeroHex, 1, 0)
				if err == nil {
					body.Close()
				}
				return err
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var conns, requests, credentialed atomic.Int64
			target := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Header.Get("Authorization") != "" {
					credentialed.Add(1)
				}
			}))
			target.Config.ConnState = func(_ net.Conn, st http.ConnState) {
				if st == http.StateNew {
					conns.Add(1)
				}
			}
			target.Start()
			t.Cleanup(target.Close)
			_, port, err := net.SplitHostPort(target.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			location := "http://" + net.JoinHostPort("localhost", port) + "/elsewhere"

			// redirected counts redirects answered to an authenticated request;
			// misrouted counts requests for another host that were sent here,
			// which is where a dial of the endpoint for any address would put them.
			var redirected, misrouted atomic.Int64
			reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Host != flatHost {
					misrouted.Add(1)
					http.NotFound(w, r)
					return
				}
				if u, p, ok := r.BasicAuth(); !ok || u != user || p != pass {
					w.Header().Set("WWW-Authenticate", `Basic realm="flat"`)
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				switch r.URL.Path {
				case "/v2/":
					w.WriteHeader(http.StatusOK)
				case tc.path:
					redirected.Add(1)
					http.Redirect(w, r, location, http.StatusTemporaryRedirect)
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(reg.Close)

			ep := RegistryEndpoint{Addr: reg.Listener.Addr().String()}
			tr := endpointTransport(flatHost, ep, nil)
			t.Cleanup(tr.CloseIdleConnections)

			err = tc.get(context.Background(), ep, tr)
			if redirected.Load() == 0 {
				t.Fatalf("the registry never redirected an authenticated request; the row proves nothing (err = %v)", err)
			}
			if err == nil || !strings.Contains(err.Error(), "refusing to dial") {
				t.Errorf("err = %v, want a refused dial", err)
			}
			if n := conns.Load(); n != 0 {
				t.Errorf("redirect target saw %d connections, want 0", n)
			}
			if n := requests.Load(); n != 0 {
				t.Errorf("redirect target served %d requests, want 0", n)
			}
			if n := credentialed.Load(); n != 0 {
				t.Errorf("redirect target received a credential %d times, want none", n)
			}
			if n := misrouted.Load(); n != 0 {
				t.Errorf("the endpoint received %d requests for another host, want 0", n)
			}
		})
	}
}
