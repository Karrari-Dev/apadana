package apikey

import (
	"context"

	"apadana.local/apadana/internal/panel/identity"
)

type Gate interface {
	List(context.Context, identity.Admin) (View, error)
	Create(context.Context, identity.Admin, Input, Note) (Issued, error)
	Revoke(context.Context, identity.Admin, int64, Note) (Key, error)
	Rotate(context.Context, identity.Admin, int64, Note) (Issued, error)
	Authenticate(context.Context, string) (Principal, error)
}
