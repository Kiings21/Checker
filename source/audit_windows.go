package main

import (
	"context"
	"encoding/json"
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

func archiveWorker(ext string) {
	job, e := windows.CreateJobObject(nil, nil)
	if e != nil {
		return
	}
	defer windows.CloseHandle(job)
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY
	limits.ProcessMemoryLimit = 512 << 20
	if _, e = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); e != nil {
		return
	}
	if windows.AssignProcessToJobObject(job, windows.CurrentProcess()) != nil {
		return
	}
	st, e := os.Stdin.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > 96<<20 {
		return
	}
	json.NewEncoder(os.Stdout).Encode(unpack(os.Stdin, st.Size(), ext))
}
func (s *Scan) archive(p string) ArchiveResult {
	fail := ArchiveResult{Partial: true}
	exe, e := os.Executable()
	if e != nil {
		return fail
	}
	f, e := os.Open(p)
	if e != nil {
		return fail
	}
	defer f.Close()
	ctx, cancel := context.WithTimeout(s.ctx, 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "--archive-read", strings.ToLower(filepath.Ext(p)))
	cmd.Stdin = f
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	raw, e := cmd.Output()
	var r ArchiveResult
	if e != nil || len(raw) > 1<<20 || json.Unmarshal(raw, &r) != nil {
		return fail
	}
	return r
}
func originalName(p string) string {
	size, e := windows.GetFileVersionInfoSize(p, nil)
	if e != nil || size < 4 || size > 1<<20 {
		return ""
	}
	buf := make([]byte, size)
	base := unsafe.Pointer(&buf[0])
	if windows.GetFileVersionInfo(p, 0, size, base) != nil {
		return ""
	}
	var tr *[2]uint16
	var n uint32
	if windows.VerQueryValue(base, `\VarFileInfo\Translation`, unsafe.Pointer(&tr), &n) != nil || n < 4 || tr == nil {
		return ""
	}
	var v *uint16
	if windows.VerQueryValue(base, fmt.Sprintf(`\StringFileInfo\%04x%04x\OriginalFilename`, tr[0], tr[1]), unsafe.Pointer(&v), &n) != nil || v == nil || n < 2 || n > 261 {
		return ""
	}
	return basename(windows.UTF16ToString(unsafe.Slice(v, int(n))))
}
