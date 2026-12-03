package main

import "syscall"

// naoDespejavel impede que outro processo do mesmo usuário leia /proc/<kh>/environ e /proc/<kh>/mem,
// onde está a credencial do kh. O execve devolve o atributo ao padrão no filho.
func naoDespejavel() error {
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 0, 0); errno != 0 {
		return errno
	}
	return nil
}
