package tpm

import "net/netip"

// AllowLoopbackForTests lets issuer certificates be served from 127.0.0.1 until the returned
// function is called.
func AllowLoopbackForTests(allow bool) (restore func()) {
	prev := testAllowLoopback
	testAllowLoopback = allow
	return func() { testAllowLoopback = prev }
}

// BlockedChainAddr exposes the address policy to the tests.
func BlockedChainAddr(ip string, allowPrivate bool) bool {
	return blockedAddr(netip.MustParseAddr(ip), allowPrivate)
}

// ViewChainAddrAs presents every dialled address as view(addr) to the address policy until the
// returned function is called.
func ViewChainAddrAs(view func(string) string) (restore func()) {
	prev := testViewAddr
	testViewAddr = func(ip netip.Addr) netip.Addr { return netip.MustParseAddr(view(ip.String())) }
	return func() { testViewAddr = prev }
}
