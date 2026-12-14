//go:build !linux

package sslhost

func Import(ImportRequest) error { return ImportError("helper") }
