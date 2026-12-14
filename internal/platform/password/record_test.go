package password

import (
	"errors"
	"testing"
)

func TestPasswordValidateRecordIsPureAndStrict(t *testing.T) {
	admission <- struct{}{}
	defer func() { <-admission }()
	if err := ValidateRecord(syntheticRecord()); err != nil {
		t.Fatal("canonical profile record rejected or admission used")
	}
	if err := ValidateRecord("synthetic malformed PHC"); !errors.Is(err, ErrRecord) {
		t.Fatal("malformed profile record accepted")
	}
}
