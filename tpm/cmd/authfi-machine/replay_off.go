//go:build !tpmreplay

package main

import (
	"flag"
	"io"

	"github.com/authfi/authfi-go-sdk/agent"
)

// A normal build has no replay aid: the flag does not exist and nothing resends a request.
func replayFlag(*flag.FlagSet, string) *bool { return new(bool) }

func enableFinishReplay(io.Writer) {}

func replayOption(io.Writer) agent.Option { return func(*agent.Agent) {} }
