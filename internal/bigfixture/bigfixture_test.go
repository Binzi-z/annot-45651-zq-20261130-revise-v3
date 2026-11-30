package bigfixture

import (
	"testing"

	"example.com/defensive/task45651/internal/engine"
)

// 中等规模下验证“改一段只重查一段”的全部性质；百万级规模由 CLI 跑并计时。
func TestMutateOneSegmentRechecksOne(t *testing.T) {
	f := Generate(20_000, 250, []byte("ABCD"))
	elapsed, ok := f.Baseline()
	if !ok {
		t.Fatal("baseline fixture must pass both verifiers")
	}
	t.Logf("baseline: segments=%d full verify=%s", len(f.Report.Records), elapsed)

	// 对首段、中段、末段各改一次，每次实际重查分段数都必须是 1。
	for _, idx := range []int{0, len(f.Report.Records) / 2, len(f.Report.Records) - 1} {
		rec := f.Report.Records[idx]
		target := f.Report.Tape[rec.Start]
		res := f.MutateAndRecheck(idx, rec.Length-1, f.alternativeSymbol(target))
		if !res.RootsAgree || !res.FullAccepted {
			t.Fatalf("segment %d: rootsAgree=%v accepted=%v", idx, res.RootsAgree, res.FullAccepted)
		}
		if res.RecheckedSegments != 1 {
			t.Fatalf("segment %d rechecked %d segments, want exactly 1", idx, res.RecheckedSegments)
		}
		if res.OldChecksum == res.NewChecksum {
			t.Fatalf("segment %d checksum did not change", idx)
		}
		t.Logf("mutated segment %d/%d: rechecked=%d (full would be %d), inc=%dms full=%dms",
			idx, res.TotalSegments, res.RecheckedSegments, res.TotalSegments,
			res.IncrementalMillis, res.FullVerifyMillis)
	}
}

// 连续多段修改：第 i 次修改只重查 1 段，累计重查 i 段，全量根值始终一致。
func TestSuccessiveMutations(t *testing.T) {
	f := Generate(5_000, 100, []byte("AB"))
	if _, ok := f.Baseline(); !ok {
		t.Fatal("baseline failed")
	}
	for i := 0; i < 5; i++ {
		rec := f.Report.Records[i*3]
		sym := f.alternativeSymbol(f.Report.Tape[rec.Start])
		res := f.MutateAndRecheck(i*3, 0, sym)
		if res.RecheckedSegments != 1 || !res.RootsAgree || !res.FullAccepted {
			t.Fatalf("mutation %d: %+v", i, res)
		}
	}
	// 最终状态再独立直算一次全带根值，确认累计增量与一次性重算相同。
	eng := engine.New([]byte(f.Report.Alphabet), len(f.Report.Tape))
	direct, err := eng.Digest([]byte(f.Report.Tape))
	if err != nil {
		t.Fatal(err)
	}
	declared, err := engine.ParseValue(f.Report.DeclaredTapeRoot)
	if err != nil {
		t.Fatal(err)
	}
	if direct != declared {
		t.Fatalf("after 5 mutations, direct root %d != maintained root %d", direct, declared)
	}
}
