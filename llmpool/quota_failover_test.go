package llmpool

import (
	"context"
	"errors"
	"testing"
)

func TestQuotaExhaustedFailsOver(t *testing.T) {
	ctx := context.Background()
	cases := []string{
		`anthropic: status 400: {"error":{"message":"You have used up today's text quota"}}`,
		`anthropic: status 403: insufficient_quota`,
		`anthropic: status 400: 额度已用完，请明天再试`,
		`anthropic: status 429: quota_exceeded rate_limit_exceeded`,
		`billing hard limit reached`,
	}
	for _, msg := range cases {
		err := errors.New(msg)
		if !isQuotaExhausted(err) {
			t.Errorf("isQuotaExhausted(%q) = false", msg)
		}
		if !shouldFailover(ctx, err) {
			t.Errorf("shouldFailover(%q) = false", msg)
		}
		if !isHardFailure(err) {
			t.Errorf("isHardFailure(%q) = false", msg)
		}
	}
	// Plain 400 and plain rate limit keep prior behavior.
	if shouldFailover(ctx, errors.New(`anthropic: status 400: invalid request body`)) {
		t.Error("plain 400 must not fail over")
	}
	if isQuotaExhausted(errors.New(`anthropic: status 429: rate limit exceeded, retry in 3s`)) {
		t.Error("transient rate limit must not be classified as quota exhaustion")
	}
	if !shouldFailover(ctx, errors.New(`anthropic: status 429: rate limit exceeded`)) {
		t.Error("429 must still fail over")
	}
}
