//go:build !linux

package main

// simplificação: fora do Linux não há trava equivalente; tratar quando o --proxy for usado em sandbox lá
func naoDespejavel() error { return nil }
