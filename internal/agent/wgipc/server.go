package wgipc

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	"apadana.local/apadana/internal/agent/wireguardexec"
	"apadana.local/apadana/internal/domain/accounting"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/domain/wgepoch"
	"apadana.local/apadana/internal/domain/wgpolicy"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/localipc"
)

type Server struct {
	node            string
	authority       *wireguardexec.LocalAuthority
	executor        *wireguardexec.Executor
	material        *MaterialStore
	journal         *journal.Store
	mu              sync.Mutex
	openVPN         func(context.Context, []OpenVPNLimit, bool) error
	openVPNSessions func(context.Context) ([]OpenVPNSession, error)
	openVPNUsage    func(context.Context) ([]OpenVPNUsage, error)
	openVPNTrust    func(context.Context, OpenVPNTrust) error
	ocserv          func(context.Context, []OcservLimit, bool) error
	ocservUsage     func(context.Context) ([]OcservUsage, error)
	ocservTrust     func(context.Context, OcservTrust) error
	l2tp            func(context.Context, []L2TPLimit) ([]L2TPUsage, error)
	l2tpTrust       func(context.Context, L2TPTrust) error
	staged          []stagedEnsure
	snapshot        *RestoreSnapshot
}

type stagedEnsure struct {
	batch   string
	command command.Command
	binding journal.CounterBinding
	psk     [32]byte
}

func (s *Server) SetOcservTrust(fn func(context.Context, OcservTrust) error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.ocservTrust = fn
	s.mu.Unlock()
}

func (s *Server) SetL2TPTrust(fn func(context.Context, L2TPTrust) error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.l2tpTrust = fn
	s.mu.Unlock()
}

func (s *Server) SetL2TP(fn func(context.Context, []L2TPLimit) ([]L2TPUsage, error)) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.l2tp = fn
	s.mu.Unlock()
}

func (s *Server) SetOcservUsage(fn func(context.Context) ([]OcservUsage, error)) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.ocservUsage = fn
	s.mu.Unlock()
}

func (s *Server) SetOcserv(fn func(context.Context, []OcservLimit, bool) error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.ocserv = fn
	s.mu.Unlock()
}

func (s *Server) SetOpenVPN(fn func(context.Context, []OpenVPNLimit, bool) error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.openVPN = fn
	s.mu.Unlock()
}

func (s *Server) SetOpenVPNSessions(fn func(context.Context) ([]OpenVPNSession, error)) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.openVPNSessions = fn
	s.mu.Unlock()
}

func (s *Server) SetOpenVPNUsage(fn func(context.Context) ([]OpenVPNUsage, error)) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.openVPNUsage = fn
	s.mu.Unlock()
}

func (s *Server) SetOpenVPNTrust(fn func(context.Context, OpenVPNTrust) error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.openVPNTrust = fn
	s.mu.Unlock()
}

func NewServer(node string, a *wireguardexec.LocalAuthority, e *wireguardexec.Executor, m *MaterialStore, j *journal.Store) (*Server, error) {
	if !command.ValidID(node) || a == nil || e == nil || m == nil || j == nil {
		return nil, wireguardexec.ErrInvalid
	}
	return &Server{node: node, authority: a, executor: e, material: m, journal: j}, nil
}
func (s *Server) Serve(ctx context.Context, ch *localipc.Channel) error {
	if s == nil || ctx == nil || ch == nil {
		return wireguardexec.ErrInvalid
	}
	session, err := s.authority.OpenSession(ctx, ch)
	if err != nil {
		return err
	}
	life, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() { cancel(); _ = session.Close(); workers.Wait() }()
	var sendMu sync.Mutex
	send := func(f frame) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		b, err := encode(f)
		defer clear(b)
		if err == nil {
			err = ch.Send(life, b)
		}
		if err != nil {
			cancel()
			_ = ch.Close()
			return ErrUnavailable
		}
		return nil
	}
	id, err := newID()
	if err != nil {
		return err
	}
	if err = send(frame{Version: 2, Kind: "hello", ID: id, Nonce: session.ID(), Node: s.node, Epoch: session.Epoch()}); err != nil {
		return err
	}
	active := make(chan struct{}, maxCalls)
	var activeMu sync.Mutex
	ids := make(map[string]bool, maxCalls)
	for {
		raw, err := ch.Receive(life)
		if err != nil {
			clear(raw)
			return ErrUnavailable
		}
		f, err := decode(raw)
		clear(raw)
		if err != nil {
			return err
		}
		base := frame{Version: 2, Kind: f.Kind, ID: f.ID, Nonce: session.ID()}
		if f.Nonce != session.ID() {
			f.clear()
			return ErrProtocol
		}
		reply := frame{Version: 2, Kind: "reply", ID: f.ID, Nonce: session.ID()}
		switch f.Kind {
		case "backup":
			base.Body = f.Body
			if !equalShape(f, base) {
				f.clear()
				return ErrProtocol
			}
			body := f.Body
			f.clear()
			if runBackup == nil || !backupCommand(body) {
				reply.Code = "invalid"
			} else {
				go runBackup(body)
				reply.Code = "ok"
			}
			if err = send(reply); err != nil {
				return err
			}
		case "listener":
			base.Listener = f.Listener
			base.Limit = f.Limit
			base.UDP = f.UDP
			base.Body = f.Body
			if !equalShape(f, base) {
				f.clear()
				return ErrProtocol
			}
			text, err := serveListener(f.Listener, f.Limit, f.UDP, f.Body)
			f.clear()
			if errors.Is(err, ErrPortBusy) {
				reply.Code = "busy"
			} else if errors.Is(err, ErrPortReserved) {
				reply.Code = "reserved"
			} else if err != nil {
				reply.Code = errorCode(err)
			} else {
				reply.Code = "ok"
				reply.Body = text
			}
			if err = send(reply); err != nil {
				return err
			}
		case "ping":
			if !equalShape(f, base) {
				f.clear()
				return ErrProtocol
			}
			f.clear()
			reply.Code = "ok"
			if err = send(reply); err != nil {
				return err
			}
		case "heartbeat":
			base.Sequence, base.Epoch = f.Sequence, f.Epoch
			if !equalShape(f, base) || f.Sequence == 0 || f.Epoch == 0 {
				f.clear()
				return ErrProtocol
			}
			controlCtx, controlCancel := context.WithTimeout(life, 4*time.Second)
			err = session.Heartbeat(controlCtx, f.Nonce, f.Sequence, f.Epoch)
			controlCancel()
			f.clear()
			reply.Code = errorCode(err)
			if err = send(reply); err != nil {
				return err
			}
		case "apply", "apply_recovery", "apply_restore", "counters", "pending", "ack", "first_pending", "first_ack", "epoch_pending", "epoch_ack", "billing_open", "openvpn_limit", "openvpn_sessions", "openvpn_trust", "ocserv_limit", "ocserv_usage", "ocserv_trust", "l2tp_limit", "l2tp_trust", "stage_ensure", "commit_ensures", "commit_restores", "highwater":
			switch f.Kind {
			case "stage_ensure":
				base.Command = f.Command
				base.Binding = f.Binding
				base.PSK = f.PSK
				base.Batch = f.Batch
			case "commit_ensures", "commit_restores":
				base.Batch = f.Batch
			case "apply", "apply_recovery", "apply_restore":
				base.Command = f.Command
				base.Binding = f.Binding
				base.PSK = f.PSK
			case "counters":
				base.Interface = f.Interface
			case "pending", "first_pending", "epoch_pending":
				base.Limit = f.Limit
			case "ack":
				base.Samples = f.Samples
			case "first_ack", "epoch_ack":
				base.Digests = f.Digests
			case "billing_open":
				base.User, base.Period = f.User, f.Period
			case "openvpn_limit":
				base.OpenVPN = f.OpenVPN
				base.Partial = f.Partial
			case "ocserv_limit":
				base.Ocserv = f.Ocserv
				base.Partial = f.Partial
			case "l2tp_limit":
				base.L2TP = f.L2TP
			case "openvpn_trust":
				base.OpenVPNTrust = f.OpenVPNTrust
			case "ocserv_trust":
				base.OcservTrust = f.OcservTrust
			case "l2tp_trust":
				base.L2TPTrust = f.L2TPTrust
			}
			if !equalShape(f, base) {
				f.clear()
				return ErrProtocol
			}
			activeMu.Lock()
			duplicate := ids[f.ID]
			if !duplicate {
				ids[f.ID] = true
			}
			activeMu.Unlock()
			if duplicate {
				f.clear()
				return ErrProtocol
			}
			select {
			case active <- struct{}{}:
			default:
				activeMu.Lock()
				delete(ids, f.ID)
				activeMu.Unlock()
				f.clear()
				reply.Code = "busy"
				if err = send(reply); err != nil {
					return err
				}
				continue
			}
			workers.Add(1)
			budget := 25 * time.Second
			if f.Kind == "commit_ensures" || f.Kind == "commit_restores" {
				budget = 70 * time.Second
			}
			go func(f frame, reply frame, budget time.Duration) {
				defer workers.Done()
				defer f.clear()
				defer func() { <-active; activeMu.Lock(); delete(ids, f.ID); activeMu.Unlock() }()
				op, cancel := context.WithTimeout(life, budget)
				defer cancel()
				caller, err := session.Caller(op)
				if err == nil {
					err = s.execute(op, caller, &f, &reply)
				}
				reply.Code = errorCode(err)
				if err != nil && f.Command != nil {
					log.Printf("wireguard %s %s node=%s resource=%s generation=%d revision=%d failed: %v", f.Kind, f.Command.Operation, f.Command.NodeID, f.Command.ResourceID, f.Command.Generation, f.Command.Revision, err)
				}
				if err != nil {
					reply.Receipt = nil
					reply.Counters = nil
					reply.Frames = nil
					reply.FirstUses = nil
					reply.EpochLosses = nil
					reply.Digests = nil
					reply.Fences = nil
					reply.OpenVPNSessions = nil
					reply.L2TPUsage = nil
					reply.OcservUsage = nil
					reply.Done = nil
					reply.Failed = nil
				}
				_ = send(reply)
			}(f, reply, budget)
		default:
			f.clear()
			return ErrProtocol
		}
	}
}
func (s *Server) execute(ctx context.Context, caller wireguardexec.VerifiedCaller, f, r *frame) error {
	switch f.Kind {
	case "apply", "apply_recovery", "apply_restore":
		if f.Command == nil || f.Binding == nil || f.Command.NodeID != s.node {
			return wireguardexec.ErrInvalid
		}
		if f.Kind == "apply_recovery" && (f.Command.Operation != "ensure" || f.Command.Generation != 1 || f.Command.Revision != 1) {
			return wireguardexec.ErrInvalid
		}
		if f.Kind == "apply_restore" && f.Command.Operation != "ensure" {
			return wireguardexec.ErrInvalid
		}
		var kept []byte
		if f.Command.Operation == "ensure" {
			if len(f.PSK) != 32 {
				return wireguardexec.ErrSecret
			}
			var key [32]byte
			copy(key[:], f.PSK)
			clear(f.PSK)
			kept = append([]byte(nil), key[:]...)
			defer clear(kept)
			release, err := s.material.Put(ctx, *f.Command, key)
			clear(key[:])
			if err != nil {
				return err
			}
			defer release()
		} else if len(f.PSK) != 0 {
			return wireguardexec.ErrInvalid
		}
		var v journal.Receipt
		var err error
		switch f.Kind {
		case "apply_recovery":
			v, err = s.executor.ApplyAccountedRecovery(ctx, caller, *f.Command, *f.Binding)
		case "apply_restore":
			v, err = s.executor.ApplyAccountedRestore(ctx, caller, *f.Command, *f.Binding)
		default:
			v, err = s.executor.ApplyAccounted(ctx, caller, *f.Command, *f.Binding)
		}
		if err == nil {
			r.Receipt = &v
			if f.Command.Operation == "remove" {
				s.restoreSnapshot().drop(f.Command.ResourceID, f.Command.Generation)
			} else if len(kept) == 32 {
				s.restoreSnapshot().record([]snapshotItem{{Command: command.Command{ID: f.Command.ID, NodeID: f.Command.NodeID, ResourceID: f.Command.ResourceID, Generation: f.Command.Generation, Revision: f.Command.Revision, Operation: f.Command.Operation, Payload: append([]byte(nil), f.Command.Payload...)}, Binding: *f.Binding, PSK: append([]byte(nil), kept...)}})
			}
		}
		return err
	case "highwater":
		v, err := s.journal.WireGuardHighwaters(ctx)
		if err == nil {
			r.Highwaters = v
		}
		return err
	case "counters":
		v, err := s.executor.SampleCounters(ctx, caller, f.Interface)
		if err == nil {
			r.Counters = &v
		}
		return err
	case "pending":
		if f.Limit < 1 || f.Limit > 128 {
			return wireguardexec.ErrInvalid
		}

		limit := f.Limit
		if limit > maxCounterReply {
			limit = maxCounterReply
		}
		v, err := s.journal.PendingCounterBatch(ctx, limit)
		if err == nil {
			r.Frames = v
		}
		return err
	case "ack":
		if len(f.Samples) < 1 || len(f.Samples) > 128 {
			return wireguardexec.ErrInvalid
		}
		return s.journal.AcknowledgeCounterBatch(ctx, f.Samples)
	case "first_pending":
		if f.Limit < 1 || f.Limit > wgpolicy.MaxFirstUseBatch {
			return wireguardexec.ErrInvalid
		}
		v, err := s.journal.PendingFirstUseBatch(ctx, f.Limit)
		if err == nil {
			r.FirstUses = v
		}
		return err
	case "first_ack":
		if len(f.Digests) < 1 || len(f.Digests) > wgpolicy.MaxFirstUseBatch {
			return wireguardexec.ErrInvalid
		}
		return s.journal.AcknowledgeFirstUseBatch(ctx, f.Digests)
	case "epoch_pending":
		if f.Limit < 1 || f.Limit > wgepoch.MaxLossBatch {
			return wireguardexec.ErrInvalid
		}
		v, err := s.journal.PendingEpochLossBatch(ctx, f.Limit)
		if err == nil {
			r.EpochLosses = v
		}
		return err
	case "epoch_ack":
		if len(f.Digests) < 1 || len(f.Digests) > wgepoch.MaxLossBatch {
			return wireguardexec.ErrInvalid
		}
		return s.journal.AcknowledgeEpochLossBatch(ctx, f.Digests)
	case "billing_open":
		fences, err := s.journal.OpenBillingPeriod(ctx, f.User, f.Period)
		if err != nil {
			if errors.Is(err, journal.ErrConflict) {
				return wireguardexec.ErrForeign
			}
			if errors.Is(err, accounting.ErrInvalid) {
				return wireguardexec.ErrInvalid
			}
			return err
		}
		r.Fences = fences
		return nil
	case "openvpn_limit":
		if validOpenVPNLimits(f.OpenVPN) != nil {
			return wireguardexec.ErrInvalid
		}
		s.mu.Lock()
		apply := s.openVPN
		s.mu.Unlock()
		if apply == nil {
			if len(f.OpenVPN) == 0 {
				return nil
			}
			return ErrOpenVPNAbsent
		}
		return apply(ctx, append([]OpenVPNLimit(nil), f.OpenVPN...), f.Partial)
	case "ocserv_limit":
		if validOcservLimits(f.Ocserv) != nil {
			return wireguardexec.ErrInvalid
		}
		s.mu.Lock()
		applyOcserv := s.ocserv
		s.mu.Unlock()
		if applyOcserv == nil {
			if len(f.Ocserv) == 0 {
				return nil
			}
			return ErrOcservAbsent
		}
		return applyOcserv(ctx, append([]OcservLimit(nil), f.Ocserv...), f.Partial)
	case "ocserv_usage":
		s.mu.Lock()
		usageFn := s.ocservUsage
		s.mu.Unlock()
		if usageFn == nil {
			return ErrOcservAbsent
		}
		usage, err := usageFn(ctx)
		if err != nil {
			return err
		}
		if validOcservUsage(usage) != nil {
			return wireguardexec.ErrInvalid
		}
		r.OcservUsage = append([]OcservUsage(nil), usage...)
		return nil
	case "l2tp_limit":
		if validL2TPLimits(f.L2TP) != nil {
			return wireguardexec.ErrInvalid
		}
		s.mu.Lock()
		applyL2TP := s.l2tp
		s.mu.Unlock()
		if applyL2TP == nil {
			if len(f.L2TP) == 0 {
				return nil
			}
			return ErrL2TPAbsent
		}
		usage, err := applyL2TP(ctx, append([]L2TPLimit(nil), f.L2TP...))
		if err != nil {
			return err
		}
		if validL2TPUsage(usage) != nil {
			return wireguardexec.ErrInvalid
		}
		r.L2TPUsage = append([]L2TPUsage(nil), usage...)
		return nil
	case "ocserv_trust":
		if validOcservTrust(f.OcservTrust) != nil {
			return wireguardexec.ErrInvalid
		}
		s.mu.Lock()
		applyOcservTrust := s.ocservTrust
		s.mu.Unlock()
		if applyOcservTrust == nil {
			return ErrOcservAbsent
		}
		trust := *f.OcservTrust
		trust.Logins = append([]OcservLogin(nil), f.OcservTrust.Logins...)
		return applyOcservTrust(ctx, trust)
	case "l2tp_trust":
		if validL2TPTrust(f.L2TPTrust) != nil {
			return wireguardexec.ErrInvalid
		}
		s.mu.Lock()
		applyL2TPTrust := s.l2tpTrust
		s.mu.Unlock()
		if applyL2TPTrust == nil {
			return ErrL2TPAbsent
		}
		l2tpTrust := *f.L2TPTrust
		l2tpTrust.Logins = append([]L2TPLogin(nil), f.L2TPTrust.Logins...)
		return applyL2TPTrust(ctx, l2tpTrust)
	case "openvpn_trust":
		if validOpenVPNTrust(f.OpenVPNTrust) != nil {
			return wireguardexec.ErrInvalid
		}
		s.mu.Lock()
		applyTrust := s.openVPNTrust
		s.mu.Unlock()
		if applyTrust == nil {
			return ErrOpenVPNAbsent
		}
		return applyTrust(ctx, *f.OpenVPNTrust)
	case "openvpn_sessions":
		s.mu.Lock()
		list := s.openVPNSessions
		s.mu.Unlock()
		if list == nil {
			return ErrOpenVPNAbsent
		}
		rows, err := list(ctx)
		if err != nil {
			return err
		}
		if validOpenVPNSessions(rows) != nil {
			return wireguardexec.ErrInvalid
		}
		r.OpenVPNSessions = append([]OpenVPNSession(nil), rows...)
		s.mu.Lock()
		usageFn := s.openVPNUsage
		s.mu.Unlock()
		if usageFn != nil {
			usage, usageErr := usageFn(ctx)
			if usageErr != nil {
				return usageErr
			}
			if validOpenVPNUsage(usage) != nil {
				return wireguardexec.ErrInvalid
			}
			r.OpenVPNUsage = append([]OpenVPNUsage(nil), usage...)
		}
		return nil
	case "stage_ensure":
		return s.stageEnsure(f)
	case "commit_ensures", "commit_restores":
		if !command.ValidID(f.Batch) {
			return wireguardexec.ErrInvalid
		}
		return s.commitEnsures(ctx, caller, f.Batch, r, f.Kind == "commit_restores")
	}
	return wireguardexec.ErrInvalid
}

func (s *Server) stageEnsure(f *frame) error {
	if s == nil || f == nil || f.Command == nil || f.Binding == nil || !command.ValidID(f.Batch) || f.Command.Operation != "ensure" || len(f.PSK) != 32 {
		return wireguardexec.ErrInvalid
	}
	var key [32]byte
	copy(key[:], f.PSK)
	clear(f.PSK)
	payload := append([]byte(nil), f.Command.Payload...)
	cmd := *f.Command
	cmd.Payload = payload
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.staged) > 0 && s.staged[0].batch != f.Batch {
		s.wipeStagedLocked()
	}
	if len(s.staged) >= 200 {
		clear(key[:])
		clear(payload)
		return wireguardexec.ErrBusy
	}
	s.staged = append(s.staged, stagedEnsure{batch: f.Batch, command: cmd, binding: *f.Binding, psk: key})
	return nil
}

func (s *Server) wipeStagedLocked() {
	for i := range s.staged {
		clear(s.staged[i].psk[:])
		clear(s.staged[i].command.Payload)
	}
	s.staged = nil
}

func (s *Server) commitEnsures(ctx context.Context, caller wireguardexec.VerifiedCaller, batch string, r *frame, restore bool) error {
	if s == nil || r == nil || !command.ValidID(batch) {
		return wireguardexec.ErrInvalid
	}
	s.mu.Lock()
	if len(s.staged) < 1 || !restore && len(s.staged) < 2 || s.staged[0].batch != batch {
		s.wipeStagedLocked()
		s.mu.Unlock()
		return wireguardexec.ErrInvalid
	}
	items := s.staged
	s.staged = nil
	s.mu.Unlock()
	defer func() {
		for i := range items {
			clear(items[i].psk[:])
			clear(items[i].command.Payload)
		}
	}()
	releases := make([]func(), 0, len(items))
	defer func() {
		for _, release := range releases {
			if release != nil {
				release()
			}
		}
	}()
	fresh := make([]wireguardexec.FreshEnsure, len(items))
	for i, item := range items {
		release, err := s.material.Put(ctx, item.command, item.psk)
		if err != nil {
			return err
		}
		releases = append(releases, release)
		fresh[i] = wireguardexec.FreshEnsure{Command: item.command, Binding: item.binding}
	}
	apply := s.executor.ApplyFreshBatch
	if restore {
		apply = s.executor.RestoreBatch
	}
	outcomes, err := apply(ctx, caller, fresh)
	if err != nil {
		return err
	}
	byID := make(map[string]int, len(items))
	for i := range items {
		byID[items[i].command.ID] = i
	}
	kept := make([]snapshotItem, 0, len(outcomes))
	for _, outcome := range outcomes {
		if outcome.OK {
			r.Done = append(r.Done, outcome.ID)
			if i, ok := byID[outcome.ID]; ok {
				item := items[i]
				kept = append(kept, snapshotItem{Command: command.Command{ID: item.command.ID, NodeID: item.command.NodeID, ResourceID: item.command.ResourceID, Generation: item.command.Generation, Revision: item.command.Revision, Operation: item.command.Operation, Payload: append([]byte(nil), item.command.Payload...)}, Binding: item.binding, PSK: append([]byte(nil), item.psk[:]...)})
			}
			continue
		}
		if outcome.ID != "" {
			r.Failed = append(r.Failed, outcome.ID)
		}
	}
	s.restoreSnapshot().record(kept)
	for i := range kept {
		clear(kept[i].PSK)
	}
	return nil
}
