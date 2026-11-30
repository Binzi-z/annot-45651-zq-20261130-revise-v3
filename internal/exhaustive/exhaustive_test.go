package exhaustive

import (
	"testing"

	"example.com/defensive/task45651/internal/builder"
	"example.com/defensive/task45651/internal/report"
)

func TestExhaustiveShortTapes(t *testing.T) {
	st := Run(5, func(format string, args ...any) {
		t.Helper()
		t.Fatalf(format, args...)
	})
	t.Logf("tapes=%d partitions=%d honest=%d mutants=%d accepted=%d rejected=%d",
		st.Tapes, st.Partitions, st.HonestCases, st.Mutants, st.Accepted, st.Rejected)
	if st.Accepted != st.HonestCases {
		t.Fatalf("every honest case must be accepted: %d/%d", st.Accepted, st.HonestCases)
	}
	if st.Rejected != st.Mutants {
		t.Fatalf("every mutant must be rejected: %d/%d", st.Rejected, st.Mutants)
	}
}

// 专项：保留段被拆开——正式记录本身按更细的切分登记，合并必须仍等于整带摘要。
func TestSegmentSplitAcrossRecords(t *testing.T) {
	alpha := []byte("AB")
	tape := []byte("ABABA")
	// 采集器 1 只交一整段 [0,5)，采集器 2 把同一内容拆成 5 个逐符号正式记录。
	whole := builder.SegmentsFromPartition([]int{5})
	split := []report.Record{
		{ID: "s0", Start: 0, Length: 1},
		{ID: "s1", Start: 1, Length: 1},
		{ID: "s2", Start: 2, Length: 1},
		{ID: "s3", Start: 3, Length: 1},
		{ID: "s4", Start: 4, Length: 1},
	}
	r1, _ := builder.Build(builder.Plan{Title: "whole", Alphabet: alpha, Tape: tape,
		Records: whole, Manifest: manifestInOrder(whole, nil)})
	r2, _ := builder.Build(builder.Plan{Title: "split", Alphabet: alpha, Tape: tape,
		Records: split, Manifest: manifestInOrder(split, nil)})

	v1, v2 := report.Verify(r1), report.Verify(r2)
	if !v1.Accepted || !v2.Accepted {
		t.Fatalf("both must be accepted: %v %v", v1.Findings, v2.Findings)
	}
	if v1.TapeRoot != v2.TapeRoot || v1.ManifestRoot != v2.ManifestRoot {
		t.Fatalf("split changes the root: %s vs %s", v1.ManifestRoot, v2.ManifestRoot)
	}
}

// 专项：空段独立核对（首部、中部、尾部空记录）。
func TestEmptySegments(t *testing.T) {
	alpha := []byte("AB")
	tape := []byte("ABA")
	recs := []report.Record{
		{ID: "e0", Start: 0, Length: 0}, // 首部空段
		{ID: "r1", Start: 0, Length: 2},
		{ID: "e2", Start: 2, Length: 0}, // 中部空段
		{ID: "r3", Start: 2, Length: 1},
		{ID: "e4", Start: 3, Length: 0}, // 尾部空段
	}
	r, _ := builder.Build(builder.Plan{Title: "empty segments", Alphabet: alpha, Tape: tape,
		Records: recs, Manifest: manifestInOrder(recs, nil)})
	v := report.Verify(r)
	if !v.Accepted {
		t.Fatalf("empty-segment report rejected: %v", v.Findings)
	}
	if v.Stats.EmptySegmentCount != 3 {
		t.Fatalf("empty count = %d, want 3", v.Stats.EmptySegmentCount)
	}
}

// 专项：中间撤回——撤回段夹在两个保留段之间，去除影响后根值仍可逐位还原。
func TestMiddleRevocation(t *testing.T) {
	alpha := []byte("ABCD")
	tape := []byte("ABCDABCD") // 三段等长
	recs := builder.SegmentsFromPartition([]int{3, 2, 3})
	recs[1].Withdrawn = true
	r, _ := builder.Build(builder.Plan{Title: "middle revoked", Alphabet: alpha, Tape: tape,
		Records: recs, Manifest: manifestInOrder(recs, map[int]bool{1: true})})
	v := report.Verify(r)
	if !v.Accepted || !v.ReversibilityOK {
		t.Fatalf("middle revocation: accepted=%v findings=%v", v.Accepted, v.Findings)
	}
	// 保留根值必须等于首尾两段贡献之和，而不等于全带根值。
	if v.RetainedRoot == v.TapeRoot {
		t.Fatal("retained root must differ from full tape root after revocation")
	}
}
