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
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// CodesignTool is the production SignatureInspector. It shells out to the macOS
// codesign and spctl tools to read a Mach-O's signature facts. It is darwin-only
// in practice (the tools exist only there); off darwin its methods will error,
// which the fail-closed policy gate surfaces.
//
// The zero value is usable.
type CodesignTool struct{}

// Signed reports whether path has any valid code signature (ad-hoc included):
// `codesign --verify` exits 0.
func (CodesignTool) Signed(ctx context.Context, path string) (bool, error) {
	return runCodesignVerify(ctx, []string{"--verify", "--strict", path})
}

// runCodesignVerify runs codesign with a verification argv, under the check
// deadline, and maps its exit status to a verdict (exitVerdict): exit 0 is
// "validly signed", any non-zero exit is "not validly signed", and a failure to
// run the tool, a timeout (ErrSignatureCheckTimeout) or a cancellation is an
// error.
//
// It is shared by the per-binary inspector and the tree signer so both read a
// non-zero exit the same way. That reading is deliberately coarse — codesign exits
// non-zero for "unsigned", for "signature invalid", and for "this arch is not in
// this file" alike — and the coarseness is safe in one direction only: every
// non-zero verdict leads a caller to sign or to refuse, never to trust. A caller
// that needs the distinction must name the arch it is asking about (see
// CodesignTreeSigner.VerifyArch and pickVerifyArch, which is why that choice is
// made from the file's own slice list rather than assumed).
func runCodesignVerify(ctx context.Context, args []string) (bool, error) {
	return exitVerdict(runTool(ctx, checkTimeout, nil, nil, "codesign", args...))
}

// exitVerdict maps one check run's error to a verdict. The abort test comes
// FIRST: a tool killed at its deadline, or stopped by a cancelled caller, also
// exits non-zero, and reading that as "not validly signed" would turn a hung
// policy daemon into an unsigned verdict. Only then is a non-zero exit "not
// validly signed"; any other failure to run the tool is an error.
func exitVerdict(err error) (bool, error) {
	if err == nil {
		return true, nil
	}
	if toolAborted(err) {
		return false, err
	}
	if exitErr := (&exec.ExitError{}); asExit(err, exitErr) {
		// Non-zero exit means not validly signed; not a tool failure.
		return false, nil
	}
	return false, err
}

// ErrSignatureNotInspected reports that codesign did not say who signed a
// binary: it exited non-zero, or its description names neither an ad-hoc
// signature nor a signing authority. It is not a verdict, so a caller must
// refuse the binary rather than read it as "not ad-hoc".
var ErrSignatureNotInspected = errors.New("image: code signature could not be inspected")

// AdHoc reports whether path's signature is ad-hoc. A false with a nil error is
// a positive statement: codesign named a signing authority. Every other outcome
// is an error, because "could not describe the signature" must not pass for
// "has a real authority".
//
// It does not use exitVerdict, whose reading of a non-zero exit as a plain
// false is safe only where false leads to a refusal. Here false leads to trust.
func (CodesignTool) AdHoc(ctx context.Context, path string) (bool, error) {
	// codesign writes the description to stderr. The second v is required: at
	// -dv it prints no Authority lines at all.
	var stderr bytes.Buffer
	if err := runTool(ctx, checkTimeout, nil, &stderr, "codesign", "-dvv", path); err != nil {
		if toolAborted(err) {
			return false, err
		}
		return false, fmt.Errorf("%w: codesign -dvv: %w", ErrSignatureNotInspected, err)
	}
	return adHocFromDescription(stderr.String())
}

// adHocFromDescription reads the output of `codesign -dvv`. An ad-hoc signature
// prints "Signature=adhoc" and an adhoc CodeDirectory flag; any mention of
// adhoc counts, which can only refuse more. Otherwise one line must name an
// authority ("Authority=<certificate name>"). "Authority=(unavailable)", which
// codesign prints when it cannot read the certificates, names none.
func adHocFromDescription(out string) (bool, error) {
	if strings.Contains(out, "adhoc") {
		return true, nil
	}
	for line := range strings.Lines(out) {
		name, ok := strings.CutPrefix(line, "Authority=")
		if name = strings.TrimSpace(name); ok && name != "" && name != "(unavailable)" {
			return false, nil
		}
	}
	return false, fmt.Errorf("%w: codesign named no signing authority", ErrSignatureNotInspected)
}

// Notarized reports whether path passes Gatekeeper notarization assessment:
// `spctl --assess --type execute` exits 0.
func (CodesignTool) Notarized(ctx context.Context, path string) (bool, error) {
	return exitVerdict(runTool(ctx, checkTimeout, nil, nil, "spctl", "--assess", "--type", "execute", path))
}

// asExit reports whether err is, or wraps, an *exec.ExitError, copying it into
// dst. It looks through wrapping, so a killed tool's exit error wrapped with an
// abort cause would also match; that is why exitVerdict must test toolAborted
// before it.
func asExit(err error, dst *exec.ExitError) bool {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		*dst = *ee
		return true
	}
	return false
}
