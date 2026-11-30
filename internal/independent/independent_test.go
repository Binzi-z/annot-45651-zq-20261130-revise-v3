package independent

import (
	"testing"

	"example.com/defensive/task45651/internal/builder"
	"example.com/defensive/task45651/internal/report"
)

// 独立验证器 B 的直接单测：诚实通过、各类违规的问题码、与 A 的逐字段比对。
func TestIndependentHonestAndTampered(t *testing.T) {
	alpha := []byte("AB")
	tape := []byte("ABABAB")
	recs := builder.SegmentsFromPartition([]int{2, 2, 2})
	refs := make([]report.Reference, 0, len(recs))
	for _, rec := range recs {
		refs = append(refs, report.Reference{RecordID: rec.ID, AtOffset: rec.Start, ClaimedLength: rec.Length})
	}
	honest, _ := builder.Build(builder.Plan{Title: "b", Alphabet: alpha, Tape: tape, Records: recs, Manifest: refs})

	vb := Verify(honest)
	if !vb.Accepted || len(vb.Codes) != 0 {
		t.Fatalf("honest: accepted=%v codes=%v", vb.Accepted, vb.Codes)
	}
	if !vb.ReversibilityOK || !vb.PrefixOK {
		t.Fatalf("flags rev=%v prefix=%v", vb.ReversibilityOK, vb.PrefixOK)
	}
	if diffs := Compare(report.Verify(honest), vb); len(diffs) != 0 {
		t.Fatalf("A/B differ on honest report: %v", diffs)
	}

	tamper := map[string]func(r *report.Report){
		report.CodeLengthMismatch: func(r *report.Report) { r.Manifest[0].ClaimedLength++ },
		report.CodeUnknownRecord:  func(r *report.Report) { r.Manifest = append(r.Manifest, report.Reference{RecordID: "ghost"}) },
		report.CodeDuplicateCount: func(r *report.Report) {
			r.Manifest = append(r.Manifest, report.Reference{RecordID: "r01", AtOffset: 2, ClaimedLength: 2})
		},
		report.CodeReuseFirstOccurrence: func(r *report.Report) { r.Manifest[1].Reuse = true },
		report.CodeReuseBytesDiffer: func(r *report.Report) {
			r.Manifest = append(r.Manifest, report.Reference{RecordID: "r00", AtOffset: 1, Reuse: true, ClaimedLength: 2})
		},
		report.CodeWithdrawnReferenced: func(r *report.Report) { r.Records[2].Withdrawn = true },
		report.CodeChecksumMismatch:    func(r *report.Report) { r.Records[0].Checksum = "0" },
		report.CodeTapeRootMismatch:    func(r *report.Report) { r.DeclaredTapeRoot = "0" },
	}
	for wantCode, tweak := range tamper {
		r := *honest
		r.Records = append([]report.Record(nil), honest.Records...)
		r.Manifest = append([]report.Reference(nil), honest.Manifest...)
		tweak(&r)
		builder.RecomputeRoots(&r)
		if wantCode == report.CodeTapeRootMismatch {
			r.DeclaredTapeRoot = "0" // RecomputeRoots 会覆盖，改在其后
		}
		got := Verify(&r)
		if got.Accepted {
			t.Fatalf("%s: unexpectedly accepted", wantCode)
		}
		if !contains(got.Codes, wantCode) {
			t.Fatalf("%s: code missing, got %v", wantCode, got.Codes)
		}
		if diffs := Compare(report.Verify(&r), got); len(diffs) != 0 {
			t.Fatalf("%s: A/B differ: %v", wantCode, diffs)
		}
	}
}

func contains(codes []string, want string) bool {
	for _, c := range codes {
		if c == want {
			return true
		}
	}
	return false
}
