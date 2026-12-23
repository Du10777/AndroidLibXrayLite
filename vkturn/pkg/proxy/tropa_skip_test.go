// TROPA: our copy of the core carries neither WireGuardBridge/ nor tools/test.sh (the iOS bridge and
// the author's test runner); the source-scanning tests that read them are skipped here, not failed.

package proxy

import (
	"os"
	"testing"
)

// tropaSkipIfMissing skips t when one of the author's files outside pkg/ is absent from our copy.
func tropaSkipIfMissing(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if _, err := os.Stat(p); err != nil {
			t.Skipf("TROPA: %s is not in our copy of the core", p)
		}
	}
}
