package agent

import "testing"

func TestEvaluateRetestFixtures(t *testing.T) {
	fixtures := []struct {
		name string
		obs  RetestObservation
		want RetestVerdict
		why  string
	}{
		{"01_fixed_endpoint_removed_baseline_live",
			RetestObservation{BaselineStatus: 200, PocStatus: 404, EndpointRemoved: true, TargetReachable: true},
			RetestFixed, "endpoint_removed_baseline_live"},
		{"02_inconclusive_no_baseline",
			RetestObservation{TargetReachable: true},
			RetestInconclusive, "no_baseline"},
		{"03_reproduced_xss_with_control",
			RetestObservation{BaselineStatus: 200, PocStatus: 200, ControlStatus: 200, ExploitObserved: true, TargetReachable: true},
			RetestReproduced, "exploit_observed"},
		{"04_inconclusive_single_fail_no_baseline",
			RetestObservation{TargetReachable: true, SingleFailure: true},
			RetestInconclusive, "single_failure_without_baseline"},
		{"05_inconclusive_rfc1918_unreachable",
			RetestObservation{TargetReachable: false},
			RetestInconclusive, "target_unreachable"},
		{"06_inconclusive_waf_blocks_all",
			RetestObservation{BaselineStatus: 200, PocStatus: 403, WAFBlocked: true, TargetReachable: true},
			RetestInconclusive, "waf_blocks_all_attempts"},
		{"07_fixed_parameter_neutralized",
			RetestObservation{BaselineStatus: 200, PocStatus: 200, ParameterNeutral: true, IndicatorRemoved: true, TargetReachable: true},
			RetestFixed, "indicator_neutralized"},
		{"08_reproduced_idor_still_live",
			RetestObservation{BaselineStatus: 200, PocStatus: 200, ExploitObserved: true, TargetReachable: true},
			RetestReproduced, "exploit_observed"},
	}
	for _, f := range fixtures {
		got := EvaluateRetest(f.obs)
		if got.Verdict != f.want || got.Reason != f.why {
			t.Errorf("%s: got %s/%s, want %s/%s", f.name, got.Verdict, got.Reason, f.want, f.why)
		}
	}
}
