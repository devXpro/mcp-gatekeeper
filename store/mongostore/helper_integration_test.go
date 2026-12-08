//go:build integration

package mongostore_test

import (
	"context"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/devXpro/mcp-gatekeeper/internal/mongotest"
	"github.com/devXpro/mcp-gatekeeper/store"
	"github.com/devXpro/mcp-gatekeeper/store/mongostore"
)

// mongoURI is the throwaway replica set every test of the package shares; each test gets its own database.
var mongoURI string

// TestMain starts one mongo:8.0 container as a single-node replica set rs0 (package mongotest), runs the tests, and
// removes the container whatever happens.
func TestMain(m *testing.M) {
	os.Exit(mongotest.Main(&uriTests{m}))
}

// uriTests sets mongoURI once the container runs, before the first test.
type uriTests struct{ m *testing.M }

func (u *uriTests) Run() int {
	mongoURI = mongotest.URI()
	return u.m.Run()
}

// newStore opens a Store on a fresh database, with cascades, and drops the database when the test ends.
func newStore(t *testing.T, cascades ...store.Cascade) *mongostore.Store {
	t.Helper()
	s, _ := newStoreDB(t, cascades...)
	return s
}

// newStoreDB is newStore that also returns the database name.
func newStoreDB(t *testing.T, cascades ...store.Cascade) (*mongostore.Store, string) {
	t.Helper()
	return mongotest.Open(t, cascades...)
}

// rawDB returns the database dbName through a client of its own, for looking at documents as they are stored.
func rawDB(t *testing.T, dbName string) *mongo.Database {
	t.Helper()
	client, err := mongo.Connect(options.Client().ApplyURI(mongoURI))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Disconnect(context.Background()) })
	return client.Database(dbName)
}
