// Package mongotest runs a throwaway MongoDB for the integration tests of several packages (the build tag
// integration): one mongo:8.0 container per test binary, a single-node replica set rs0 (transactions need one),
// and a fresh database per test.
//
//	//go:build integration
//
//	func TestMain(m *testing.M) { os.Exit(mongotest.Main(m)) }
//
//	func TestSomething(t *testing.T) {
//		st, _ := mongotest.Open(t)
//		...
//	}
package mongotest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/devXpro/mcp-gatekeeper/store"
	"github.com/devXpro/mcp-gatekeeper/store/mongostore"
)

// uri is the replica set Main started.
var uri string

// Tests is what Main runs: a *testing.M, or a wrapper that does something before or after it.
type Tests interface{ Run() int }

// Main starts one mongo:8.0 container as a single-node replica set rs0, runs the tests, and removes the container
// whatever happens. It returns the exit code for os.Exit.
func Main(m Tests) int {
	code, err := run(m)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mongotest setup:", err)
		code = 1
	}
	return code
}

// URI is the connection string of the replica set Main started.
func URI() string { return uri }

func run(m Tests) (int, error) {
	suffix := make([]byte, 4)
	_, _ = rand.Read(suffix)
	name := "gk-mongo-" + hex.EncodeToString(suffix)

	out, err := exec.Command("docker", "run", "-d", "--rm", "--name", name, "-p", "127.0.0.1::27017", //nolint:gosec // test helper, the name is generated here
		"mongo:8.0", "--replSet", "rs0", "--bind_ip", "0.0.0.0").CombinedOutput()
	if err != nil {
		return 0, fmt.Errorf("docker run: %w: %s", err, out)
	}
	defer func() { _ = exec.Command("docker", "rm", "-f", name).Run() }() //nolint:gosec // test helper

	out, err = exec.Command("docker", "port", name, "27017/tcp").Output() //nolint:gosec // test helper
	if err != nil {
		return 0, fmt.Errorf("docker port: %w", err)
	}
	addr := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0]) // "127.0.0.1:49153"
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		return 0, fmt.Errorf("unexpected docker port output %q", out)
	}
	uri = "mongodb://" + addr + "/?directConnection=true"

	if err := initiateReplicaSet(uri); err != nil {
		return 0, err
	}
	return m.Run(), nil
}

// initiateReplicaSet waits for mongod, runs replSetInitiate and waits for the primary.
func initiateReplicaSet(uri string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	client, err := mongo.Connect(options.Client().ApplyURI(uri).SetServerSelectionTimeout(2 * time.Second))
	if err != nil {
		return err
	}
	defer func() { _ = client.Disconnect(context.Background()) }()

	admin := client.Database("admin")
	cfg := bson.D{{Key: "replSetInitiate", Value: bson.D{
		{Key: "_id", Value: "rs0"},
		{Key: "members", Value: bson.A{bson.D{{Key: "_id", Value: 0}, {Key: "host", Value: "localhost:27017"}}}},
	}}}
	var lastErr error
	for ctx.Err() == nil {
		lastErr = admin.RunCommand(ctx, cfg).Err()
		if lastErr == nil || strings.Contains(lastErr.Error(), "already initialized") {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if ctx.Err() != nil {
		return fmt.Errorf("replSetInitiate: %w", lastErr)
	}
	for ctx.Err() == nil {
		var res struct {
			Primary bool `bson:"isWritablePrimary"`
		}
		if err := admin.RunCommand(ctx, bson.D{{Key: "hello", Value: 1}}).Decode(&res); err == nil && res.Primary {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("the replica set never got a primary: %w", ctx.Err())
}

// Open opens a store on a fresh database, with cascades, and drops the database when the test ends. It returns the
// database's name too.
func Open(t testing.TB, cascades ...store.Cascade) (*mongostore.Store, string) {
	t.Helper()
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	dbName := "t_" + hex.EncodeToString(b)
	s, err := mongostore.Open(context.Background(), mongostore.Options{URI: uri, Database: dbName, Cascades: cascades})
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = s.Close()
		client, err := mongo.Connect(options.Client().ApplyURI(uri))
		if err == nil {
			_ = client.Database(dbName).Drop(context.Background())
			_ = client.Disconnect(context.Background())
		}
	})
	return s, dbName
}
