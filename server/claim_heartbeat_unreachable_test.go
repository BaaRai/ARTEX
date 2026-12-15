package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// unreachableConnector fails every connection attempt, like a database the
// worker has lost its network path to.
type unreachableConnector struct{ attempts *atomic.Int64 }

func (u unreachableConnector) Connect(context.Context) (driver.Conn, error) {
	u.attempts.Add(1)
	return nil, errors.New("dial tcp: connection refused")
}

func (u unreachableConnector) Driver() driver.Driver { return nil }

// When no heartbeat can be acknowledged (the database is unreachable, not
// rejecting the claim), the claim expires after db.IntentClaimTTL and another
// worker may take the intent over. The run must cancel itself before then
// instead of retrying forever.
func TestClaimHeartbeatCancelsWhenClaimCannotBeRenewed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int64
		sqlDB := sql.OpenDB(unreachableConnector{&attempts})
		defer sqlDB.Close()
		store := (&db.DB{DB: sqlDB}).Exploration(1)

		ctx, cancel := context.WithCancelCause(context.Background())
		defer cancel(nil)
		stop := startClaimHeartbeat(store, db.IntentClaimHeartbeatInterval, "work#1", 1, "token-1", cancel)
		defer stop()

		// Still running while the claim is valid.
		time.Sleep(db.IntentClaimTTL - 2*db.IntentClaimHeartbeatInterval)
		synctest.Wait()
		if attempts.Load() == 0 {
			t.Fatal("no heartbeat was attempted")
		}
		if ctx.Err() != nil {
			t.Fatalf("run cancelled %v after the claim, while the claim was still valid", db.IntentClaimTTL-2*db.IntentClaimHeartbeatInterval)
		}

		// Cancelled before the claim expires.
		time.Sleep(2*db.IntentClaimHeartbeatInterval - time.Second)
		synctest.Wait()
		if ctx.Err() == nil {
			t.Fatalf("run still going %v after its last acknowledged heartbeat (claim TTL %v)", db.IntentClaimTTL-time.Second, db.IntentClaimTTL)
		}
		if cause := context.Cause(ctx); !errors.Is(cause, agent.AbortWorkClaimLost) {
			t.Fatalf("cancel cause = %v, want %v", cause, agent.AbortWorkClaimLost)
		}
	})
}
