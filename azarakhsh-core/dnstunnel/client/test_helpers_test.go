package client

import (
	"testing"
	"time"

	"azarakhsh-core/dnstunnel/config"
	"azarakhsh-core/dnstunnel/logger"
)

// poolTestSetup builds a ResolverPool whose candidates (all StateUntested)
// are identified by the given keys. It returns the pool and the connections
// in the same order as keys.
func poolTestSetup(keys ...string) (*ResolverPool, []*Connection) {
	conns := make([]*Connection, 0, len(keys))
	for i, key := range keys {
		conns = append(conns, &Connection{
			Key:           key,
			Domain:        "tunnel.example.com",
			Resolver:      "10.0.0." + string(rune('1'+i)),
			ResolverPort:  53,
			ResolverLabel: key,
		})
	}
	pool := NewResolverPool(10, logger.New("TestLogger", "warn"))
	pool.SetConnections(conns)
	// SetConnections clears MTU data. Give every candidate an MTU that satisfies
	// the session MTUs the tests configure (100 up / 1000 down); tests that need
	// a different MTU override it explicitly.
	for _, key := range keys {
		pool.SetConnectionMTU(key, 150, 200, 1200)
	}
	return pool, conns
}

func buildTestClientWithResolvers(cfg config.ClientConfig, keys ...string) *Client {
	cfg.AutoSaveRankedResolvers = false
	c := New(cfg, nil, nil)
	c.active_streams = make(map[uint16]*Stream_client)

	connections := make([]Connection, 0, len(keys))
	ptrs := make([]*Connection, 0, len(keys))
	for i, key := range keys {
		conn := Connection{
			Key:           key,
			Domain:        key + ".example.com",
			Resolver:      "127.0.0.1",
			ResolverPort:  5300 + i,
			ResolverLabel: "127.0.0.1:" + string(rune('0'+i)),
		}
		connections = append(connections, conn)
	}
	for i := range connections {
		ptrs = append(ptrs, &connections[i])
	}
	c.balancer.SetConnections(ptrs)
	for _, key := range keys {
		c.balancer.SetConnectionMTU(key, 120, 180, 220)
		c.balancer.SetConnectionValidity(key, true)
	}
	return c
}

func waitForResolverHealthCondition(t *testing.T, timeout time.Duration, cond func() bool, message string) {
	t.Helper()

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}

	if cond() {
		return
	}
	t.Fatal(message)
}

// candidateSnapshotForTest returns a copy of the candidate's current
// connection (including its internal check-lease generation) so tests can
// pass it to CommitCandidateOutcome / CancelChecking as the lease.
func candidateSnapshotForTest(pool *ResolverPool, key string) Connection {
	conn, _ := pool.GetConnectionByKey(key)
	return conn
}
