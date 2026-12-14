package wgservice

import (
	"context"

	"apadana.local/apadana/internal/panel/users"
	"github.com/jackc/pgx/v5"
)

type ResellerUse struct {
	Owner                   int64
	Volume, Previous, Speed *int64
	OpenVPN                 bool
	WireGuard               bool
	AnyConnect              bool
	L2TP                    bool
	Nodes                   []string
	Creating                bool
	Deleting                bool
	SpeedSet                bool
	VolumeSet               bool
	Reseller                bool
	Activating              bool
}

var AdmitReseller func(context.Context, pgx.Tx, ResellerUse) error

var ResolveResellerSpeed func(context.Context, int64, *int64) (*int64, error)

func resellerUseFrom(current users.Account, request mutationRequest, reseller bool) ResellerUse {
	policy := current.Policy
	nodes := current.NodeIDs
	use := ResellerUse{Owner: current.OwnerID, Previous: current.Policy.VolumeBytes, Nodes: nodes}
	if request.control.Kind == "delete" {
		use.Deleting = true
		use.Volume = current.Policy.VolumeBytes
		use.Speed = current.Policy.SpeedKbps
		use.OpenVPN = policy.OpenVPNEnabled
		use.WireGuard = policy.WireGuardEnabled
		use.AnyConnect = policy.AnyConnectEnabled
		use.L2TP = policy.L2TPEnabled
		return use
	}
	change := request.change.Policy
	if change.VolumeBytes.Present {
		policy.VolumeBytes = change.VolumeBytes.Value
	}
	if change.SpeedKbps.Present {
		policy.SpeedKbps = change.SpeedKbps.Value
	}
	if change.OpenVPNEnabled.Present {
		policy.OpenVPNEnabled = change.OpenVPNEnabled.Value
	}
	if change.WireGuardEnabled.Present {
		policy.WireGuardEnabled = change.WireGuardEnabled.Value
	}
	if change.AnyConnectEnabled.Present {
		policy.AnyConnectEnabled = change.AnyConnectEnabled.Value
	}
	if change.L2TPEnabled.Present {
		policy.L2TPEnabled = change.L2TPEnabled.Value
	}
	if request.change.NodeIDs.Present {
		nodes = request.change.NodeIDs.Value
	}
	use.Volume = policy.VolumeBytes
	use.Speed = policy.SpeedKbps
	use.SpeedSet = change.SpeedKbps.Present
	use.VolumeSet = change.VolumeBytes.Present
	use.Reseller = reseller
	use.Activating = request.change.Active.Present && request.change.Active.Value
	use.OpenVPN = policy.OpenVPNEnabled && !current.Policy.OpenVPNEnabled
	use.WireGuard = policy.WireGuardEnabled && !current.Policy.WireGuardEnabled
	use.AnyConnect = policy.AnyConnectEnabled && !current.Policy.AnyConnectEnabled
	use.L2TP = policy.L2TPEnabled && !current.Policy.L2TPEnabled
	use.Nodes = nil
	if request.change.NodeIDs.Present {
		use.Nodes = nodes
	}
	return use
}

func (s *Service) applyShopSpeed(ctx context.Context, hash [32]byte, id int64, input *ChangeInput, reseller bool) error {
	if s == nil || input == nil || !reseller || !input.Policy.SpeedKbps.Present || ResolveResellerSpeed == nil {
		return nil
	}
	account, err := s.Get(ctx, hash, id)
	if err != nil {
		return err
	}
	speed, err := ResolveResellerSpeed(ctx, account.OwnerID, input.Policy.SpeedKbps.Value)
	if err != nil {
		return err
	}
	input.Policy.SpeedKbps.Value = speed
	return nil
}

func admitReseller(ctx context.Context, tx pgx.Tx, in ResellerUse) error {
	if AdmitReseller == nil {
		return nil
	}
	return AdmitReseller(ctx, tx, in)
}
