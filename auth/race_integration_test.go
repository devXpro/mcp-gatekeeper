//go:build integration

package auth

import (
	"os"
	"testing"

	"github.com/devXpro/mcp-gatekeeper/internal/mongotest"
	"github.com/devXpro/mcp-gatekeeper/store"
)

// TestMain starts a throwaway MongoDB for TestRacesMongo (package mongotest).
func TestMain(m *testing.M) {
	os.Exit(mongotest.Main(m))
}

// TestRacesMongo runs the race tests on MongoDB, whose snapshot transactions conflict only when they write the same
// document. A request of the old session waits inside its transaction, after a read, so its snapshot predates the
// recovery; and, as on SQLite, before its transaction.
func TestRacesMongo(t *testing.T) {
	open := func(t *testing.T) store.Store {
		st, _ := mongotest.Open(t)
		return st
	}
	runRaces(t, open, pauseInTx)
	t.Run("RecoveryEvictsRequestsWaitingBeforeTheirTransaction", func(t *testing.T) {
		testRecoveryEvictsRequestsInFlight(t, open, pauseBeforeTx)
	})
}
