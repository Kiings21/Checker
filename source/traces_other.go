//go:build !windows

package main

func fixedPath(p string) bool { return drivePath(p) }

// Alternate data streams are only read by the Windows collector.
func (s *Scan) zones() {}
