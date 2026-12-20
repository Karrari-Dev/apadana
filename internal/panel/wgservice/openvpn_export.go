package wgservice

import (
	"bytes"
	"context"
	"fmt"
	"io"

	"apadana.local/apadana/internal/domain/clientprofile"
	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/panel/ovpnservice"
	"apadana.local/apadana/internal/panel/protocolsettings"
	"apadana.local/apadana/internal/protocols/openvpn"
	"github.com/jackc/pgx/v5"
)

type OpenVPNExport struct {
	Username, Filename, Content, Password string
	NodeID                                int64
}

func (OpenVPNExport) String() string { return "wgservice.OpenVPNExport[redacted]" }
func (OpenVPNExport) GoString() string {
	return "wgservice.OpenVPNExport[redacted]"
}
func (OpenVPNExport) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "wgservice.OpenVPNExport[redacted]")
}

func (s *Service) ExportOpenVPN(ctx context.Context, token [32]byte, userID, nodeID int64) (OpenVPNExport, error) {
	return s.ExportOpenVPNTransport(ctx, token, userID, nodeID, "")
}

func (s *Service) ExportOpenVPNTransport(ctx context.Context, token [32]byte, userID, nodeID int64, requestedTransport string) (OpenVPNExport, error) {
	if err := s.ready(ctx, token); err != nil {
		return OpenVPNExport{}, err
	}
	if err := s.subscriptionConfigured(); err != nil {
		return OpenVPNExport{}, err
	}
	if !publicID(userID) || !publicID(nodeID) {
		return OpenVPNExport{}, ErrInvalid
	}
	if nodeID > 1 {
		return s.exportStoredOpenVPN(ctx, token, userID, nodeID, requestedTransport)
	}
	var result OpenVPNExport
	err := s.shortTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		actor, err := s.actorTx(ctx, tx, token)
		if err != nil {
			return err
		}
		account, err := s.users.GetTx(ctx, tx, userID)
		if err != nil {
			return err
		}
		if err = s.ownAccount(actor, account.OwnerID); err != nil {
			return err
		}
		if account.Deleted || !account.Active || !account.Policy.OpenVPNEnabled || !command.ValidLoginName(account.Username) || !command.ValidID(account.ResourceID) {
			return ErrNotReady
		}
		location, err := s.users.GetLocationTx(ctx, tx, nodeID)
		if err != nil {
			return err
		}
		if !contains(account.NodeIDs, location.NodeID) {
			return ErrNotFound
		}
		ifaceID, ok := s.interfaces[location.NodeID]
		if !ok || !command.ValidID(ifaceID) {
			return ErrNotReady
		}
		iface, err := s.wg.GetInterfaceTx(ctx, tx, location.NodeID, ifaceID)
		if err != nil {
			return err
		}
		host, err := openVPNClientHost(iface.Endpoint)
		if err != nil {
			return ErrNotReady
		}
		material, certificate, password, err := s.subscriptionMaterial(ctx, tx, account)
		if err != nil {
			return err
		}
		defer clear(certificate.Ciphertext)
		defer clear(password.Ciphertext)
		profile, err := openvpn.ClientFileNamed(s.openVPNKey, material, certificate, password, host, ovpnservice.Listen().Port, account.Username)
		if err != nil {
			return ErrStorage
		}
		config := profile.Config()
		secret := profile.Password()
		defer clear(config)
		defer clear(secret)
		parts := bytes.Split(secret, []byte{'\n'})
		if len(parts) != 3 || string(parts[0]) != account.Username || !credentialPassword(parts[1]) || len(parts[2]) != 0 {
			return ErrStorage
		}
		result = OpenVPNExport{Username: account.Username, NodeID: nodeID, Filename: clientprofile.RenderOpenVPN(protocolsettings.ConfigName("openvpn"), account.Username, location.Name), Content: string(config), Password: string(parts[1])}
		return ctx.Err()
	})
	if err != nil {
		return OpenVPNExport{}, serviceError(ctx, err)
	}
	content, filename, err := applyLocalOpenVPNTransport(result.Content, result.Filename, requestedTransport)
	if err != nil {
		return OpenVPNExport{}, err
	}
	result.Content = content
	result.Filename = filename
	return result, nil
}
