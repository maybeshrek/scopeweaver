package agent

// Deterministic retest evaluator (pentest fork addition, #31 from the fork survey).
//
// The LLM-driven retest conversation is the free-form path; this evaluator is a
// fixture-tested baseline that maps structured retest observations to one of
// three verdicts — reproduced / fixed / inconclusive — with a stable reason
// code. It is deliberately conservative: anything ambiguous is inconclusive.

// RetestVerdict is the outcome of a retest evaluation.
type RetestVerdict string

const (
	RetestReproduced   RetestVerdict = "reproduced"
	RetestFixed        RetestVerdict = "fixed"
	RetestInconclusive RetestVerdict = "inconclusive"
)

// RetestObservation is the structured evidence collected while replaying a
// finding's PoC during a retest.
type RetestObservation struct {
	BaselineStatus   int  `json:"baseline_status"`    // HTTP status of a normal/baseline request (0 = not captured)
	PocStatus        int  `json:"poc_status"`         // HTTP status of the exploit replay
	ControlStatus    int  `json:"control_status"`     // HTTP status of a control request (0 = none)
	ExploitObserved  bool `json:"exploit_observed"`   // the exploit effect was actually observed
	IndicatorRemoved bool `json:"indicator_removed"`  // the original sink / indicator is gone
	ParameterNeutral bool `json:"parameter_neutral"`  // the vulnerable parameter is sanitised/ignored now
	EndpointRemoved  bool `json:"endpoint_removed"`   // endpoint returns 404/410 now
	TargetReachable  bool `json:"target_reachable"`   // the target host answered at all
	WAFBlocked       bool `json:"waf_blocked"`        // WAF/challenge blocks every attempt
	SingleFailure    bool `json:"single_failure"`     // one failed attempt, no reproduction attempt
}

// RetestEvaluation is the verdict plus a stable reason code.
type RetestEvaluation struct {
	Verdict RetestVerdict `json:"verdict"`
	Reason  string        `json:"reason"`
}

// EvaluateRetest maps structured observations to a retest verdict. Rules are
// ordered so that observed exploitation always wins, then unreachable/blocked
// conditions become inconclusive, and only clear negative signals yield fixed.
func EvaluateRetest(o RetestObservation) RetestEvaluation {
	if o.ExploitObserved {
		return RetestEvaluation{Verdict: RetestReproduced, Reason: "exploit_observed"}
	}
	if !o.TargetReachable {
		return RetestEvaluation{Verdict: RetestInconclusive, Reason: "target_unreachable"}
	}
	if o.WAFBlocked {
		return RetestEvaluation{Verdict: RetestInconclusive, Reason: "waf_blocks_all_attempts"}
	}
	if o.BaselineStatus == 0 && o.SingleFailure {
		return RetestEvaluation{Verdict: RetestInconclusive, Reason: "single_failure_without_baseline"}
	}
	if o.BaselineStatus == 0 {
		return RetestEvaluation{Verdict: RetestInconclusive, Reason: "no_baseline"}
	}
	if o.EndpointRemoved {
		return RetestEvaluation{Verdict: RetestFixed, Reason: "endpoint_removed_baseline_live"}
	}
	if o.ParameterNeutral || o.IndicatorRemoved {
		return RetestEvaluation{Verdict: RetestFixed, Reason: "indicator_neutralized"}
	}
	return RetestEvaluation{Verdict: RetestInconclusive, Reason: "insufficient_evidence"}
}
