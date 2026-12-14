//go:build !windows

package main

func fixedPath(p string) bool { return drivePath(p) }
