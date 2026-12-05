package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"
	"uuid"

	"github.com/felinics/memoh/v2/bootstrap"
	iampub "github.com/felinics/memoh/v2/domains/iam/public"
	"github.com/felinics/memoh/v2/domains/notifications"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/kernel/db"
	"github.com/felinics/memoh/v2/kernel/events"
	"github.com/felinics/memoh/v2/kernel/flags"
	"github.com/felinics/memoh/v2/kernel/jobs"
	"github.com/felinics/memoh/v2/kernel/redis"
	"github.com/felinics/memoh/v2/tools/bench/benchlib"
)

const (
	ossAppPoolMaxConns    = int32(48)
	ossAdminPoolMaxConns  = int32(12)
	ossWorkerPoolMaxConns = int32(16)
	ossServerStopTimeout  = 10 * time.Second
	ossBenchEventSinkName = "bench.oss_domain_event_sink"
)

type embeddedOSSStack struct {
	infra     *benchlib.DurableInfra
	appPool   *db.Pool
	adminRO   *db.Pool
	adminRW   *db.Pool
	workPool  *db.Pool
	redisCli  *redis.Client
	asm       *bootstrap.Assembly
	workerAsm *bootstrap.WorkerAssembly
	workerCli *jobs.Client
	pubSrv    *http.Server
	adminSrv  *http.Server
	baseURL   string
	adminURL  string
}

func startEmbeddedOSSStack(ctx context.Context) (*embeddedOSSStack, error) {
	infra, err := benchlib.StartDurableInfra(ctx, bootstrap.RunMigrations)
	if err != nil {
		return nil, err
	}
	st := &embeddedOSSStack{infra: infra}
	if err := st.openPoolsAndRedis(ctx); err != nil {
		_ = st.Close(context.WithoutCancel(ctx))
		return nil, err
	}
	if err := st.assembleAndServe(ctx); err != nil {
		_ = st.Close(context.WithoutCancel(ctx))
		return nil, err
	}
	return st, nil
}

func (s *embeddedOSSStack) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ossServerStopTimeout)
	defer cancel()

	var errs []error
	if s.pubSrv != nil {
		errs = append(errs, s.pubSrv.Shutdown(stopCtx))
	}
	if s.adminSrv != nil {
		errs = append(errs, s.adminSrv.Shutdown(stopCtx))
	}
	if s.workerCli != nil {
		errs = append(errs, s.workerCli.Stop(stopCtx))
	}
	if s.workerAsm != nil {
		errs = append(errs, s.workerAsm.Close())
	}
	if s.asm != nil {
		errs = append(errs, s.asm.Close())
	}
	if s.redisCli != nil {
		errs = append(errs, s.redisCli.Close())
	}
	for _, p := range []*db.Pool{s.workPool, s.adminRW, s.adminRO, s.appPool} {
		if p != nil {
			p.Close()
		}
	}
	if s.infra != nil {
		errs = append(errs, s.infra.Close(stopCtx))
	}
	return errors.Join(errs...)
}

func (s *embeddedOSSStack) Pools() []*db.Pool {
	return []*db.Pool{s.appPool, s.adminRO, s.adminRW, s.workPool}
}

func (s *embeddedOSSStack) TriggerPeriodicMaintenance(ctx context.Context) (int, error) {
	if s == nil || s.workerAsm == nil || s.workerAsm.Registry == nil {
		return 0, nil
	}
	ids := s.workerAsm.Registry.PeriodicIDs()
	for _, id := range ids {
		if err := s.workerAsm.Registry.RunPeriodic(ctx, id); err != nil {
			return 0, fmt.Errorf("run OSS periodic %s: %w", id, err)
		}
	}
	return len(ids), nil
}

func (s *embeddedOSSStack) openPoolsAndRedis(ctx context.Context) error {
	var err error
	if s.appPool, err = db.Open(ctx, s.infra.PoolConfig("bench_app", s.infra.AppDSN, ossAppPoolMaxConns)); err != nil {
		return fmt.Errorf("open app pool: %w", err)
	}
	if s.adminRO, err = db.Open(ctx, s.infra.PoolConfig("bench_admin_ro", s.infra.AdminRODSN, ossAdminPoolMaxConns)); err != nil {
		return fmt.Errorf("open admin_ro pool: %w", err)
	}
	if s.adminRW, err = db.Open(ctx, s.infra.PoolConfig("bench_admin_rw", s.infra.AdminRWDSN, ossAdminPoolMaxConns)); err != nil {
		return fmt.Errorf("open admin_rw pool: %w", err)
	}
	if s.workPool, err = db.Open(ctx, s.infra.PoolConfig("bench_worker", s.infra.WorkerDSN, ossWorkerPoolMaxConns)); err != nil {
		return fmt.Errorf("open worker pool: %w", err)
	}
	if s.redisCli, err = redis.Open(s.infra.RedisConfig); err != nil {
		return fmt.Errorf("open redis: %w", err)
	}
	return s.redisCli.Ping(ctx)
}

func (s *embeddedOSSStack) assembleAndServe(ctx context.Context) error {
	cfg := buildEmbeddedOSSAPIConfig(s.infra)
	logger := slog.New(slog.DiscardHandler)
	ext := ossBenchEventExtension()

	if err := s.assembleAPI(cfg, logger, ext); err != nil { //nolint:contextcheck // bootstrap.AssembleWithExtension does not accept a context parameter.
		return err
	}
	workerCfg := jobs.DefaultWorkerConfig()                               // Production PollOnly (250ms) polling interval.
	if err := s.assembleWorker(cfg, workerCfg, logger, ext); err != nil { //nolint:contextcheck // bootstrap.AssembleWorkersWithExtension does not accept a context parameter.
		return err
	}
	if err := s.workerCli.Start(ctx); err != nil {
		return fmt.Errorf("start River worker client: %w", err)
	}
	return s.startHTTPListeners(ctx, cfg, logger)
}

func (s *embeddedOSSStack) assembleAPI(cfg bootstrap.APIConfig, logger *slog.Logger, ext bootstrap.Extension) error {
	enq, err := jobs.NewEnqueuer(s.appPool)
	if err != nil {
		return fmt.Errorf("new api enqueuer: %w", err)
	}
	s.asm, err = bootstrap.AssembleWithExtension(cfg, bootstrap.InfraDeps{
		Pool:          s.appPool,
		AdminROPool:   s.adminRO,
		AdminRWPool:   s.adminRW,
		Redis:         s.redisCli,
		Enqueuer:      enq,
		Flags:         flags.NewStore(nil),
		Logger:        logger,
		Env:           cfg.Env,
		I18N:          &cfg.I18N,
		IAM:           &cfg.IAM,
		Notifications: &cfg.Notifications,
	}, ext)
	if err != nil {
		return fmt.Errorf("assemble OSS API: %w", err)
	}
	return nil
}

func (s *embeddedOSSStack) assembleWorker(
	cfg bootstrap.APIConfig,
	workerCfg jobs.WorkerConfig,
	logger *slog.Logger,
	ext bootstrap.Extension,
) error {
	workerEnq, err := jobs.NewEnqueuer(s.workPool)
	if err != nil {
		return fmt.Errorf("new worker enqueuer: %w", err)
	}
	s.workerAsm, err = bootstrap.AssembleWorkersWithExtension(bootstrap.InfraDeps{
		Pool:          s.workPool,
		WorkerPool:    s.workPool,
		SystemReader:  s.workPool,
		Enqueuer:      workerEnq,
		Redis:         s.redisCli,
		Logger:        logger,
		Env:           cfg.Env,
		Worker:        &workerCfg,
		I18N:          &cfg.I18N,
		IAM:           &cfg.IAM,
		Notifications: &cfg.Notifications,
	}, ext)
	if err != nil {
		return fmt.Errorf("assemble OSS workers: %w", err)
	}
	s.workerCli, err = jobs.NewWorkerClient(s.workPool, s.workerAsm.Registry, workerCfg)
	if err != nil {
		return fmt.Errorf("new River worker client: %w", err)
	}
	return nil
}

func (s *embeddedOSSStack) startHTTPListeners(ctx context.Context, cfg bootstrap.APIConfig, logger *slog.Logger) error {
	servers := bootstrap.NewHTTPServers(cfg, s.asm, logger)
	pubURL, pubSrv, err := serveLoopbackHTTP(ctx, servers.Public)
	if err != nil {
		return fmt.Errorf("start public HTTP server: %w", err)
	}
	adminURL, adminSrv, err := serveLoopbackHTTP(ctx, servers.Admin)
	if err != nil {
		_ = pubSrv.Close()
		return fmt.Errorf("start admin HTTP server: %w", err)
	}
	s.pubSrv = pubSrv
	s.adminSrv = adminSrv
	s.baseURL = pubURL
	s.adminURL = adminURL
	return nil
}

func buildEmbeddedOSSAPIConfig(infra *benchlib.DurableInfra) bootstrap.APIConfig {
	cfg := bootstrap.DefaultAPIConfig()
	cfg.Env = "test"
	cfg.Edge.AllowLocalPlainHTTP = true
	cfg.Edge.TrustedOrigins = []string{benchlib.BenchOriginHeader}
	cfg.InternalRPC.SharedSecret = config.NewSecret(uuid.NewV4().String())

	cfg.IAM.PublicBaseURL = "http://127.0.0.1:18080"
	cfg.IAM.AdminBaseURL = "http://127.0.0.1:18081"
	cfg.IAM.FrontendBaseURL = benchlib.BenchOriginHeader
	cfg.IAM.AdminFrontendBaseURL = "http://127.0.0.1:3001"
	cfg.IAM.SessionCookieName = "__Host-memoh_sid"
	cfg.IAM.CredentialEnvironment = iampub.EnvLive
	cfg.IAM.OTPPepper = config.NewSecret("bench-otp-pepper-" + uuid.NewV4().String())
	cfg.IAM.TOTPEncryptionKey = config.NewSecret("bench-totp-key-32-bytes-01234567")

	cfg.Notifications.Provider = notifications.ProviderSMTP
	cfg.Notifications.PublicBaseURL = "http://127.0.0.1:18080"
	cfg.Notifications.FrontendBaseURL = benchlib.BenchOriginHeader
	cfg.Notifications.SuppressionPepper = config.NewSecret("bench-suppression-" + uuid.NewV4().String())
	cfg.Notifications.UnsubscribeSecret = config.NewSecret("bench-unsubscribe-" + uuid.NewV4().String())
	cfg.Notifications.JobPayloadEncryptionKey = config.NewSecret("bench-job-payload-" + uuid.NewV4().String())
	cfg.Notifications.SMTP.Host = infra.SMTPHost
	cfg.Notifications.SMTP.Port = infra.SMTPPort
	cfg.Notifications.SMTP.TLSPolicy = notifications.SMTPTLSNone

	cfg.Redis = infra.RedisConfig
	return cfg
}

func ossBenchEventExtension() bootstrap.Extension {
	return bootstrap.Extension{
		RegisterEventSubscribers: func(reg *events.SubscriberRegistry) {
			if reg == nil {
				return
			}
			reg.Register(events.Subscriber{
				Name:       ossBenchEventSinkName,
				EventTypes: []string{iampub.EventTeamAuditRecordedV1},
				HandleEffect: func(context.Context, events.StoredEvent) error {
					return nil
				},
			})
		},
	}
}

func serveLoopbackHTTP(ctx context.Context, srv *http.Server) (string, *http.Server, error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	return "http://" + ln.Addr().String(), srv, nil
}
