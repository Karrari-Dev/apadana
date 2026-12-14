package wireguardexec

func InterfaceIdentity(node string, iface OwnedInterface) ([32]byte, error) {
	if _, err := NewStaticResolver(node, iface.NamespaceID, []OwnedInterface{iface}); err != nil {
		return [32]byte{}, ErrInvalid
	}
	return identity(node, iface), nil
}
