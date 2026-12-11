package main

import (
	"fmt"
	"os/exec"
	"syscall"
	"unsafe"
)

var extKernel = syscall.NewLazyDLL("kernel32.dll")

func startExtensionProcess(cmd *exec.Cmd) (func(), error) {
	create := extKernel.NewProc("CreateJobObjectW")
	set := extKernel.NewProc("SetInformationJobObject")
	assign := extKernel.NewProc("AssignProcessToJobObject")
	job, _, err := create.Call(0, 0)
	if job == 0 {
		return nil, err
	}
	release := func() { syscall.CloseHandle(syscall.Handle(job)) }
	// JOBOBJECT_EXTENDED_LIMIT_INFORMATION. The first two int64 fields
	// are followed by LimitFlags, and all remaining fields are zero.
	var info [18]uint64
	info[2] = 0x2000 // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	size := uintptr(144)
	if unsafe.Sizeof(uintptr(0)) == 4 {
		size = 112
	}
	if ok, _, err := set.Call(job, 9, uintptr(unsafe.Pointer(&info[0])), size); ok == 0 {
		release()
		return nil, err
	}
	// Attach the child to the job before any extension code can run.
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x00000004} // CREATE_SUSPENDED
	if err := cmd.Start(); err != nil {
		release()
		return nil, err
	}
	const rights = 0x0800 | 0x0100 | 0x0001 // SUSPEND_RESUME | SET_QUOTA | TERMINATE
	process, err := syscall.OpenProcess(rights, false, uint32(cmd.Process.Pid))
	if err == nil {
		defer syscall.CloseHandle(process)
		if ok, _, e := assign.Call(job, uintptr(process)); ok == 0 {
			err = e
		} else {
			resume := syscall.NewLazyDLL("ntdll.dll").NewProc("NtResumeProcess")
			if status, _, _ := resume.Call(uintptr(process)); status != 0 {
				err = fmt.Errorf("resume extension: NTSTATUS %#x", uint32(status))
			}
		}
	}
	if err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		release()
		return nil, err
	}
	return release, nil
}
