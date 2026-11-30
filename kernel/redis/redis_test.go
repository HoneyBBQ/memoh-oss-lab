package redis_test

import (
	"bufio"
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/felinics/memoh/v2/kernel/redis"
)

func TestRedisConfigValidateAndUniversalTopologies(t *testing.T) {
	t.Parallel()

	singleCfg := redis.DefaultConfig()
	singleCfg.KeyPrefix = "app:test:"
	singleCfg.TLSEnabled = true
	singleCfg.TLSServerName = "cache.internal"
	singleClient, err := redis.Open(singleCfg)
	if err != nil {
		t.Fatalf("Open(singleCfg) failed: %v", err)
	}
	t.Cleanup(func() { _ = singleClient.Close() })
	if _, ok := singleClient.Raw().(*goredis.Client); !ok {
		t.Fatalf("expected *goredis.Client for single node, got %T", singleClient.Raw())
	}
	if got := singleClient.Key("session:1"); got != "app:test:session:1" {
		t.Fatalf("unexpected Key prefixing: %q", got)
	}

	clusterCfg := redis.DefaultConfig()
	clusterCfg.Addrs = []string{"127.0.0.1:7001", "127.0.0.1:7002"}
	clusterClient, err := redis.Open(clusterCfg)
	if err != nil {
		t.Fatalf("Open(clusterCfg) failed: %v", err)
	}
	t.Cleanup(func() { _ = clusterClient.Close() })
	if _, ok := clusterClient.Raw().(*goredis.ClusterClient); !ok {
		t.Fatalf("expected *goredis.ClusterClient for multi-addr cluster, got %T", clusterClient.Raw())
	}

	// Cluster mode must reject non-zero DB.
	badCluster := clusterCfg
	badCluster.DB = 2
	if _, err := redis.Open(badCluster); err == nil {
		t.Fatal("expected error when DB != 0 in cluster mode")
	}

	// Sentinel failover mode allows multiple sentinel addresses with MasterName and non-zero DB.
	sentinelCfg := clusterCfg
	sentinelCfg.MasterName = "primary-set"
	sentinelCfg.DB = 2
	sentinelClient, err := redis.Open(sentinelCfg)
	if err != nil {
		t.Fatalf("Open(sentinelCfg) failed: %v", err)
	}
	t.Cleanup(func() { _ = sentinelClient.Close() })

	// MinIdleConns > PoolSize must fail.
	badPool := redis.DefaultConfig()
	badPool.MinIdleConns = badPool.PoolSize + 1
	if err := badPool.Validate(); err == nil {
		t.Fatal("expected error when min_idle_conns > pool_size")
	}
}

func TestRedisOTelTracingRedactsRawCommandValues(t *testing.T) {
	addr := startFakeRESPServer(t)

	memExp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(memExp))
	prevTP := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	t.Cleanup(func() {
		otel.SetTracerProvider(prevTP)
		_ = tp.Shutdown(context.Background())
	})

	cfg := redis.DefaultConfig()
	cfg.Addrs = []string{addr}
	cfg.KeyPrefix = "app:auth:"
	cfg.MinIdleConns = 0
	client, err := redis.Open(cfg)
	if err != nil {
		t.Fatalf("redis.Open failed: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	parentCtx, parentSpan := tp.Tracer("test").Start(t.Context(), "auth_flow")
	if err := client.Raw().Set(parentCtx, client.Key("otp:user-1"), "otp-secret-998877", time.Minute).Err(); err != nil {
		t.Fatalf("redis SET failed: %v", err)
	}
	parentSpan.End()

	var foundSetSpan bool
	for _, sp := range memExp.GetSpans() {
		if strings.EqualFold(sp.Name, "set") {
			foundSetSpan = true
		}
		for _, kv := range sp.Attributes {
			val := kv.Value.String()
			if kv.Key == "db.statement" {
				t.Fatalf("expected db.statement to be disabled on Redis spans, got %q", val)
			}
			if strings.Contains(val, "otp-secret-998877") {
				t.Fatalf("Redis command secret leaked in attribute %s=%q", kv.Key, val)
			}
		}
	}
	if !foundSetSpan {
		t.Fatalf("expected redisotel client span for SET command, got spans: %+v", memExp.GetSpans())
	}
}

// startFakeRESPServer runs a minimal in-process RESP responder replying +OK to every command
// (including HELLO/CLIENT SETINFO/SET) so redisotel hooks can be verified offline.
func startFakeRESPServer(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake RESP server: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				r := bufio.NewReader(c)
				for {
					line, readErr := r.ReadString('\n')
					if readErr != nil {
						return
					}
					var firstCmd string
					if strings.HasPrefix(line, "*") {
						n, convErr := strconv.Atoi(strings.TrimSpace(line[1:]))
						if convErr != nil {
							return
						}
						for idx := range n {
							szLine, err1 := r.ReadString('\n')
							if err1 != nil || !strings.HasPrefix(szLine, "$") {
								return
							}
							sz, err2 := strconv.Atoi(strings.TrimSpace(szLine[1:]))
							if err2 != nil {
								return
							}
							buf := make([]byte, sz+2)
							if _, err3 := io.ReadFull(r, buf); err3 != nil {
								return
							}
							if idx == 0 {
								firstCmd = strings.ToUpper(string(buf[:sz]))
							}
						}
					}
					reply := "+OK\r\n"
					if firstCmd == "HELLO" {
						reply = "%0\r\n"
					}
					if _, writeErr := c.Write([]byte(reply)); writeErr != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}
