//go:build !tpmreplay

package tpm

import "context"

// replayFinish is a no-op in a normal build: the verification aid is compiled in only with the
// tpmreplay build tag.
func replayFinish(context.Context, *client, finishRequest) {}
