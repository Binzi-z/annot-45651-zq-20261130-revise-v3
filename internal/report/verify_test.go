package report_test

import (
	"testing"

	"example.com/defensive/task45651/internal/builder"
	"example.com/defensive/task45651/internal/engine"
	"example.com/defensive/task45651/internal/field"
	"example.com/defensive/task45651/internal/report"
)

func honestThreeSegmentReport(t *testing.T) *report.Report {
	t.Helper()
	alpha := []byte("AB")
	tape := []byte("ABABAB")
	recs := builder.SegmentsFromPartition([]int{2, 2, 2})
	refs := make([]report.Reference, 0, len(recs))
	for _, rec := range recs {
		refs = append(refs, report.Reference{RecordID: rec.ID, AtOffset: rec.Start, ClaimedLength: rec.Length})
	}
	r, _ := builder.Build(builder.Plan{Title: "unit", Alphabet: alpha, Tape: tape,
		Records: recs, Manifest: refs})
	return r
}

func TestVerifyHonestReport(t *testing.T) {
	v := report.Verify(honestThreeSegmentReport(t))
	if !v.Accepted {
		t.Fatalf("honest report rejected: %v", v.Findings)
	}
	if !v.ReversibilityOK || !v.PrefixOK {
		t.Fatalf("flags: rev=%v prefix=%v", v.ReversibilityOK, v.PrefixOK)
	}
	if v.Stats.RecordCount != 3 || v.Stats.ReferenceCount != 3 {
		t.Fatalf("stats wrong: %+v", v.Stats)
	}
}

func TestVerifyRejectsEachTamperClass(t *testing.T) {
	cases := []struct {
		name          string
		tweak         func(r *report.Report)
		code          string
		postRecompute bool // 篡改必须发生在根值重算之后，否则会被正确值覆盖
	}{
		{"tape length mismatch", func(r *report.Report) { r.TapeLength++ }, report.CodeLengthMismatch, false},
		{"unknown symbol", func(r *report.Report) { b := []byte(r.Tape); b[0] = 'Z'; r.Tape = string(b) }, report.CodeUnknownSymbol, false},
		{"bad checksum", func(r *report.Report) { r.Records[0].Checksum = "0" }, report.CodeChecksumMismatch, false},
		{"bad field element", func(r *report.Report) { r.Records[0].Checksum = "not-a-number" }, report.CodeBadFieldElement, false},
		{"record out of tape", func(r *report.Report) { r.Records[0].Start = 99 }, report.CodeRangeOutOfTape, false},
		{"overlapping records", func(r *report.Report) { r.Records[1].Start = 1 }, report.CodeOrderOverlap, false},
		{"claimed length", func(r *report.Report) { r.Manifest[1].ClaimedLength++ }, report.CodeLengthMismatch, false},
		{"ghost reference", func(r *report.Report) {
			r.Manifest = append(r.Manifest, report.Reference{RecordID: "nope", AtOffset: 0, ClaimedLength: 1})
		}, report.CodeUnknownRecord, false},
		{"revoked then referenced", func(r *report.Report) {
			r.Records[0].Withdrawn = true // 清单仍引用它 → E_WITHDRAWN_REFERENCED
		}, report.CodeWithdrawnReferenced, false},
		{"duplicate count", func(r *report.Report) {
			r.Manifest = append(r.Manifest, report.Reference{RecordID: "r00", AtOffset: 0, ClaimedLength: 2})
		}, report.CodeDuplicateCount, false},
		{"reuse first occurrence", func(r *report.Report) { r.Manifest[0].Reuse = true }, report.CodeReuseFirstOccurrence, false},
		{"bad declared root", func(r *report.Report) { r.DeclaredRoot = "0" }, report.CodeRootMismatch, true},
		{"bad tape root", func(r *report.Report) { r.DeclaredTapeRoot = "0" }, report.CodeTapeRootMismatch, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := honestThreeSegmentReport(t)
			if !tc.postRecompute {
				tc.tweak(r)
			}
			builder.RecomputeRoots(r)
			if tc.postRecompute {
				tc.tweak(r)
			}
			v := report.Verify(r)
			if v.Accepted {
				t.Fatalf("%s: unexpectedly accepted", tc.name)
			}
			found := false
			for _, f := range v.Findings {
				if f.Code == tc.code {
					found = true
				}
			}
			if !found {
				t.Fatalf("%s: missing code %s, got %v", tc.name, tc.code, v.Findings)
			}
		})
	}
}

func TestEmptyAndWithdrawnRecords(t *testing.T) {
	alpha := []byte("AB")
	tape := []byte("ABAB")
	recs := []report.Record{
		{ID: "e0", Start: 0, Length: 0},
		{ID: "r1", Start: 0, Length: 2},
		{ID: "w2", Start: 2, Length: 2, Withdrawn: true},
	}
	r, _ := builder.Build(builder.Plan{Title: "edge", Alphabet: alpha, Tape: tape,
		Records: recs, Manifest: []report.Reference{
			{RecordID: "e0", AtOffset: 0, ClaimedLength: 0},
			{RecordID: "r1", AtOffset: 0, ClaimedLength: 2},
		}})
	v := report.Verify(r)
	if !v.Accepted {
		t.Fatalf("edge report rejected: %v", v.Findings)
	}
	if v.Stats.EmptySegmentCount != 1 || v.Stats.WithdrawnCount != 1 {
		t.Fatalf("stats: %+v", v.Stats)
	}
	tr, _ := engine.ParseValue(v.TapeRoot)
	rr, _ := engine.ParseValue(v.RetainedRoot)
	if tr == rr {
		t.Fatal("withdrawn contribution must change the retained root")
	}
	if field.Add(rr, field.Sub(tr, rr)) != tr {
		t.Fatal("restore identity failed")
	}
}

func TestLegalReuseFlow(t *testing.T) {
	r := honestThreeSegmentReport(t) // 三段内容全是 "AB"
	r.Manifest = append(r.Manifest, report.Reference{RecordID: "r00", AtOffset: 2, Reuse: true, ClaimedLength: 2})
	builder.RecomputeRoots(r)
	v := report.Verify(r)
	if !v.Accepted {
		t.Fatalf("legal reuse rejected: %v", v.Findings)
	}
	if v.Stats.LegalReuseCount != 1 || len(v.SameDigestPairs) == 0 {
		t.Fatalf("reuse=%d pairs=%v", v.Stats.LegalReuseCount, v.SameDigestPairs)
	}

	// 复用落点字节不同必须被拒。
	r.Tape = "ABXXXX"
	r.TapeLength = 6
	v2 := report.Verify(r)
	if v2.Accepted {
		t.Fatal("reuse onto different bytes must be rejected")
	}
}
