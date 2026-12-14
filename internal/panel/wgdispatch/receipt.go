package wgdispatch

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"math"
	"time"

	"apadana.local/apadana/internal/domain/command"
	"apadana.local/apadana/internal/platform/journal"
	"apadana.local/apadana/internal/platform/postgres"
	"apadana.local/apadana/internal/protocols/wireguard"
)

var ErrReceipt = errors.New("wireguard receipt does not match claimed delivery")

func ValidateReceipt(delivery postgres.Delivery, authenticatedNode string, receipt journal.Receipt) error {
	if !command.ValidID(authenticatedNode) || authenticatedNode != delivery.NodeID ||
		!command.ValidID(delivery.LeaseToken) || !receiptTime(delivery.LeaseUntil) ||
		delivery.Attempts < 1 || int64(delivery.Attempts) > math.MaxInt32 ||
		!receiptTime(receipt.CompletedAt) || len(delivery.Digest) != sha256.Size || len(receipt.Digest) != sha256.Size {
		return ErrReceipt
	}

	decoded, err := wireguard.DecodePeerCommand(delivery.Command)
	if err != nil || !bytes.Equal(delivery.Payload, decoded.Envelope.Payload) ||
		subtle.ConstantTimeCompare(delivery.Digest, decoded.Digest[:]) != 1 {
		return ErrReceipt
	}
	c := decoded.Envelope
	if receipt.CommandID != c.ID || receipt.NodeID != c.NodeID || receipt.ResourceID != c.ResourceID ||
		receipt.Generation != c.Generation || receipt.Revision != c.Revision || receipt.Operation != c.Operation ||
		subtle.ConstantTimeCompare(receipt.Digest, decoded.Digest[:]) != 1 {
		return ErrReceipt
	}
	return nil
}

func receiptTime(value time.Time) bool {
	return !value.IsZero() && value.Year() >= 1 && value.Year() <= 9999
}
