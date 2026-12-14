package password

func ValidateRecord(record string) error {
	salt, digest, err := parseRecord(record)
	defer clear(salt[:])
	defer clear(digest[:])
	return err
}
