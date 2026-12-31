// SPDX-License-Identifier: Apache-2.0

package capability

import (
	"testing"
	"time"
)

func TestDeriveMCPReviewState(t *testing.T) {
	now := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	future := now.Add(time.Hour)
	past := now.Add(-time.Hour)
	cases := []struct {
		name    string
		verdict string
		reviewRel,
		reviewTool,
		rel, tool string
		reviewer, registrant string
		validUntil           *time.Time
		want                 MCPReviewState
	}{
		{"missing", "", "", "", "rd", "td", "", "reg", nil, MCPReviewStateMissing},
		{"rejected", string(VerdictRejected), "rd", "td", "rd", "td", "rev", "reg", nil, MCPReviewStateRejected},
		{"approved", string(VerdictApproved), "rd", "td", "rd", "td", "rev", "reg", &future, MCPReviewStateApproved},
		{"approved no expiry", string(VerdictApproved), "rd", "td", "rd", "td", "rev", "reg", nil, MCPReviewStateApproved},
		{"expired", string(VerdictApproved), "rd", "td", "rd", "td", "rev", "reg", &past, MCPReviewStateExpired},
		{"release digest mismatch", string(VerdictApproved), "other", "td", "rd", "td", "rev", "reg", nil, MCPReviewStateMismatched},
		{"tool digest mismatch", string(VerdictApproved), "rd", "other", "rd", "td", "rev", "reg", nil, MCPReviewStateMismatched},
		{"self review", string(VerdictApproved), "rd", "td", "rd", "td", "reg", "reg", nil, MCPReviewStateMalformed},
		{"unknown verdict", "weird", "rd", "td", "rd", "td", "rev", "reg", nil, MCPReviewStateMalformed},
	}
	for _, tc := range cases {
		got := deriveMCPReviewState(tc.verdict, tc.reviewRel, tc.reviewTool, tc.rel, tc.tool, tc.reviewer, tc.registrant, tc.validUntil, now)
		if got != tc.want {
			t.Fatalf("%s: state = %q, want %q", tc.name, got, tc.want)
		}
	}
}
