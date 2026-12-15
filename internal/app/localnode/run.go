package localnode

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"time"

	"apadana.local/apadana/internal/agent/wgipc"
	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/panel/backup"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/localipc"
	"apadana.local/apadana/internal/platform/wgnative"
	"apadana.local/apadana/internal/protocols/sessioncount"
)

func roleError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func Run(ctx context.Context, cfg Config) (result error) {
	if ctx == nil {
		return ErrConfig
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	v, err := validated(cfg)
	if err != nil {
		return err
	}
	wireguardexec.PeerBillable = wireGuardBillable
	wireguardexec.CounterContinuityPath = "/var/lib/apadana/local-node/wg-counter-continuity.json"
	if err := platformAllowed(); err != nil {
		return err
	}

	listener, activated, err := localipc.Activated(v.config.SocketPath, v.config.APIUID, v.config.APIGID)
	if err != nil {
		return roleError(ctx, ErrRuntime)
	}
	defer func() {
		if listener != nil && listener.Close() != nil && result == nil {
			result = ErrRuntime
		}
	}()
	startup, cancelStartup := context.WithTimeout(ctx, 30*time.Second)
	defer cancelStartup()
	owned, err := resolveInterfaces(startup, v.interfaces)
	if err != nil {
		return roleError(ctx, err)
	}
	native, err := wgnative.New()
	if err != nil {
		return roleError(ctx, ErrInterface)
	}

	for _, iface := range owned {
		if _, err := native.ReadCounters(startup, iface.Native); err != nil {
			return roleError(ctx, ErrInterface)
		}
	}
	j, err := journal.Open(startup, v.config.JournalDirectory, v.config.NodeID)
	if err != nil {
		return roleError(ctx, ErrRuntime)
	}
	var authority *wireguardexec.LocalAuthority
	var material *wgipc.MaterialStore
	var executor *wireguardexec.Executor
	var cancelRole context.CancelFunc
	var samplerDone chan error
	var policyDone chan error
	var managedStartup *managedStartupContext
	defer func() {
		if cancelRole != nil {
			cancelRole()
		}
		managedStartup.close()

		cleanupFailed := false
		if authority != nil && authority.Close() != nil {
			cleanupFailed = true
		}
		if policyDone != nil {
			<-policyDone
		}
		if executor != nil && executor.Close() != nil {
			cleanupFailed = true
		}
		if samplerDone != nil {
			<-samplerDone
		}
		if material != nil && material.Close() != nil {
			cleanupFailed = true
		}
		if j.Close() != nil {
			cleanupFailed = true
		}
		if cleanupFailed && result == nil {
			result = ErrRuntime
		}
	}()
	if err = bindNativeEpochs(startup, v.config.NodeID, owned, j, native); err != nil {
		return roleError(ctx, ErrInterface)
	}
	_ = os.WriteFile(sessioncount.RestoreSignal, []byte("1\n"), 0o644)
	bound := time.Now()
	resolver, err := wireguardexec.NewStaticResolver(v.config.NodeID, v.config.NamespaceID, owned)
	if err != nil {
		return ErrConfig
	}
	authority, err = wireguardexec.NewLocalAuthority(startup, wireguardexec.LocalAuthorityConfig{NodeID: v.config.NodeID, APIUID: v.config.APIUID, Journal: j})
	if err != nil {
		return roleError(ctx, ErrRuntime)
	}
	material, err = wgipc.NewMaterialStore(v.config.NodeID)
	if err != nil {
		return ErrRuntime
	}
	if v.config.PolicyDirectory == "" {
		executor, err = wireguardexec.New(v.config.NodeID, j, resolver, native, authority, material)
	} else {
		managedStartup, err = newManagedStartupContext(ctx, startup)
		if err != nil {
			return roleError(ctx, err)
		}
		configured := make([]wireguardexec.PolicyInterface, len(owned))
		for i, iface := range owned {
			configured[i] = wireguardexec.PolicyInterface{Interface: iface, Directory: filepath.Join(v.config.PolicyDirectory, iface.ID)}
		}
		executor, err = wireguardexec.NewManaged(managedStartup.ctx, v.config.NodeID, j, resolver, native, authority, material, configured)
	}
	if err != nil {
		return roleError(ctx, ErrRuntime)
	}
	executor.SetConnectionSeatCheck(wireGuardSeatApproved)
	server, err := wgipc.NewServer(v.config.NodeID, authority, executor, material, j)
	if err != nil {
		return ErrRuntime
	}
	hookIface := ""
	if len(owned) > 0 {
		hookIface = owned[0].Native.Name
	}
	installListenerHooks(hookIface)

	server.SetRestoreSnapshot(wgipc.OpenRestoreSnapshot(filepath.Join(v.config.JournalDirectory, "wireguard-restore.json")))
	server.SetOpenVPN(enforceSupervisedOpenVPN)
	server.SetOcserv(enforceSupervisedOcserv)
	server.SetOcservUsage(reportSupervisedOcserv)
	server.SetOcservTrust(applySupervisedOcservLogins)
	server.SetL2TP(enforceSupervisedL2TP)
	server.SetL2TPTrust(applySupervisedL2TPLogins)
	server.SetOpenVPNSessions(listSupervisedOpenVPN)
	server.SetOpenVPNUsage(reportSupervisedOpenVPN)
	server.SetOpenVPNTrust(applySupervisedOpenVPNTrust)
	if !activated {
		listener, err = localipc.Listen(v.config.SocketPath, v.config.APIUID, v.config.APIGID)
	}
	if err != nil {
		return roleError(ctx, ErrRuntime)
	}
	if err := startup.Err(); err != nil {
		return roleError(ctx, ErrRuntime)
	}
	if managedStartup != nil {
		if err := managedStartup.commit(); err != nil {
			return roleError(ctx, err)
		}
	}
	cancelStartup()
	committed := time.Now()
	life, cancel := context.WithCancel(ctx)
	cancelRole = cancel
	ids := make([]string, len(owned))
	for i, iface := range owned {
		ids[i] = iface.ID
	}

	samplerDone = make(chan error, 1)
	go func() {
		samplerDone <- superviseLoop(life, "wireguard sampler", func(ctx context.Context) error { return server.RunSampler(ctx, ids) })
	}()
	if v.config.PolicyDirectory != "" {
		policyDone = make(chan error, 1)
		go func() {
			policyDone <- superviseLoop(life, "wireguard policy watchdog", executor.RunPolicyWatchdog)
		}()
	}

	_ = ensureTransit(life)

	prepareInstalledProtocols(v.config.JournalDirectory)
	wgipc.SetCertificateIssue(startCertificate)

	stopSeatBroker, brokerErr := startOpenVPNSeatBroker(life, v.config.JournalDirectory, v.config.APIUID, v.config.APIGID)
	if brokerErr == nil {
		defer stopSeatBroker()
		go superviseOpenVPN(life, v.config.JournalDirectory)
		go superviseL2TP(life, v.config.JournalDirectory)
	} else {
		log.Print("VPN seat broker unavailable")
	}
	go applyListenQueue(life)

	go superviseOcserv(life, v.config.JournalDirectory)

	if len(owned) > 0 {
		go superviseWireGuardSessions(life, owned[0].Native.Name, v.config.APIUID, v.config.APIGID)
	}
	iface := ""
	if len(owned) > 0 {
		iface = owned[0].Native.Name
	}
	go superviseLiveDirectory(life, iface, v.config.APIUID, v.config.APIGID, v.config.JournalDirectory)
	go compactJournal(life, j)
	journalDir := v.config.JournalDirectory
	apiUID, apiGID := int(v.config.APIUID), int(v.config.APIGID)
	wgipc.SetBackup(func(body string) { backup.Dispatch(journalDir, apiUID, apiGID, body) })
	backup.ServeQueue(life, v.config.JournalDirectory, v.config.APIUID, v.config.APIGID)
	_, _ = server.RestoreFromSnapshot(life)
	log.Printf("local node serving after bind: managed=%s total=%s", committed.Sub(bound).Round(time.Millisecond), time.Since(bound).Round(time.Millisecond))
	for {
		channel, err := listener.Accept(life)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if life.Err() != nil {
				return ErrRuntime
			}

			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, localipc.ErrDenied) {
				continue
			}
			return ErrRuntime
		}
		_ = server.Serve(life, channel)
		_ = channel.Close()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if life.Err() != nil {
			return ErrRuntime
		}
	}
}
