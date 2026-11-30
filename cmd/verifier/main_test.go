package main

import (
	"encoding/json"
	"strings"
	"testing"

	"example.com/defensive/task45651/internal/builder"
	"example.com/defensive/task45651/internal/report"
)

// CLI 端到端：诚实报告接受，篡改根值后拒绝，且 A/B 始终一致。
func TestVerifyReport(t *testing.T) {
	alpha := []byte("01")
	tape := []byte("0110")
	recs := builder.SegmentsFromPartition([]int{2, 2})
	r, _ := builder.Build(builder.Plan{Title: "cli", Alphabet: alpha, Tape: tape,
		Records: recs, Manifest: inOrder(recs)})

	honest, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	out, accepted, err := verifyReport(honest)
	if err != nil || !accepted {
		t.Fatalf("honest report: accepted=%v err=%v", accepted, err)
	}
	if !strings.Contains(string(out), `"aBAgree": true`) {
		t.Fatalf("certificate missing A/B agreement: %s", out)
	}

	r.DeclaredRoot = "0"
	bad, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	out, accepted, err = verifyReport(bad)
	if err != nil || accepted {
		t.Fatalf("tampered report must be rejected: accepted=%v err=%v", accepted, err)
	}
	if !strings.Contains(string(out), report.CodeRootMismatch) {
		t.Fatalf("certificate missing %s: %s", report.CodeRootMismatch, out)
	}
}
