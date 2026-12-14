package apikey

import "context"

type boundKey struct{}

type bound struct {
	id    int64
	scope string
}

func Bind(ctx context.Context, id int64, scope string) context.Context {
	if ctx == nil || id < 1 || scope == "" {
		return ctx
	}
	return context.WithValue(ctx, boundKey{}, bound{id: id, scope: scope})
}

func Bound(ctx context.Context) (int64, string, bool) {
	if ctx == nil {
		return 0, "", false
	}
	item, ok := ctx.Value(boundKey{}).(bound)
	if !ok || item.id < 1 || item.scope == "" {
		return 0, "", false
	}
	return item.id, item.scope, true
}
