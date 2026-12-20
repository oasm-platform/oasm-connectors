//go:build !linux

package main

// The connector runs only in a Linux container.
func disableDumping() error { return nil }
