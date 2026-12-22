//go:build tpmreplay

package tpm

import (
	"context"
	"errors"
	"fmt"
	"net/http"
)

var finishReplay func(result string)

// SetFinishReplay makes Enrol resend each accepted finish request once and pass the platform's
// answer (a refusal code and reason, or "accepted") to report. It exists only in a build with the
// tpmreplay tag, as a verification aid; nothing is kept.
func SetFinishReplay(report func(result string)) { finishReplay = report }

func replayFinish(ctx context.Context, c *client, fin finishRequest) {
	if finishReplay == nil {
		return
	}
	var again finishReply
	err := c.post(ctx, "finish", http.StatusCreated, fin, &again)
	var re *RefusedError
	switch {
	case err == nil:
		finishReplay("accepted")
	case errors.As(err, &re):
		finishReplay(fmt.Sprintf("refused %s %s", re.Code, re.Reason))
	default:
		finishReplay("not answered")
	}
}
