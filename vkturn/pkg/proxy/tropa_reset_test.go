// Tropa: a new session of the wrapper forgets the last guest failure of an earlier one.

package proxy

import (
	"errors"
	"testing"
)

func TestTropaResetWorkspaceMintError(t *testing.T) {
	tropaNoteMint(errors.New("captcha of an earlier session"))
	if LastWorkspaceMintError() == nil {
		t.Fatal("the failure is not kept")
	}
	ResetWorkspaceMintError()
	if err := LastWorkspaceMintError(); err != nil {
		t.Fatalf("still kept after the reset: %v", err)
	}
}
