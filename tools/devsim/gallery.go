package main

import (
	"context"
	"os"
	"strings"

	"github.com/felinics/memoh/v2/bootstrap"
	"github.com/felinics/memoh/v2/domains/notifications"
	"github.com/felinics/memoh/v2/kernel/config"
	"github.com/felinics/memoh/v2/tools/devsim/simlib"
)

func ossSamplePayloads() map[string]simlib.SamplePayloadEntry {
	return simlib.OSSSamplePayloads("")
}

func newNotificationsModule(cfgPath string) *notifications.Module {
	notifCfg := simlib.DefaultDevNotificationsConfig()
	if trimmed := strings.TrimSpace(cfgPath); trimmed != "" {
		if _, statErr := os.Stat(trimmed); statErr == nil {
			if loaded, loadErr := config.Load(bootstrap.DefaultAllInOneConfig(), []string{trimmed}, ""); loadErr == nil {
				notifCfg = loaded.Notifications
			}
		}
	}
	return notifications.New(notifCfg, notifications.Dependencies{})
}

func renderAllOSSGallery(mod *notifications.Module) ([]simlib.RenderedEmailItem, []simlib.RenderedInboxItem, error) {
	return simlib.RenderGallery(mod, ossSamplePayloads())
}

func runEmailGallery(
	ctx context.Context,
	opts simOptions,
	mp *mailpitClient,
) (galleryAuditReport, error) {
	//nolint:contextcheck // notifications.New constructs synchronous embedded templates without accepting a request context.
	mod := newNotificationsModule(opts.cfgPath)
	defer func() { _ = mod.Close() }()

	emails, inboxItems, err := renderAllOSSGallery(mod)
	if err != nil {
		return galleryAuditReport{}, err
	}
	return simlib.DeliverAndAuditGallery(ctx, mp, opts.smtpAddr, simlib.GalleryDefaultFromHeader, emails, inboxItems, opts.minHTMLScore, opts.checkLinks)
}
