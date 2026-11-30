// verifier 是封存带合并报告的命令行验证工具（Windows Go）。
//
// 用法：
//
//	verifier demo                      演示：诚实合并、等长段交换、中间撤回、复用与重复计数
//	verifier sample <report.json>      导出一份含中间撤回与合法复用的示例报告
//	verifier verify <report.json>      对一份报告同时跑验证器 A 与独立验证器 B，输出判定证书
//	verifier exhaustive                短符号带穷举切分，输出规模与 A/B 一致性
//	verifier big [-n 1000000] [-s 1000] 大夹具：改一段并输出实际重查分段数与计时
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"example.com/defensive/task45651/internal/bigfixture"
	"example.com/defensive/task45651/internal/builder"
	"example.com/defensive/task45651/internal/exhaustive"
	"example.com/defensive/task45651/internal/independent"
	"example.com/defensive/task45651/internal/report"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "demo":
		runDemo()
	case "sample":
		if len(os.Args) != 3 {
			usage()
			os.Exit(2)
		}
		runSample(os.Args[2])
	case "verify":
		if len(os.Args) != 3 {
			usage()
			os.Exit(2)
		}
		runVerify(os.Args[2])
	case "exhaustive":
		runExhaustive()
	case "big":
		runBig(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: verifier {demo|sample <out.json>|verify <report.json>|exhaustive|big [-n N] [-s SEGSIZE]}")
}

// runSample 导出一份 6 符号带的报告：三段、中段撤回、r00 在偏移 4 合法复用一次。
func runSample(path string) {
	alpha := []byte("01")
	tape := []byte("011001")
	recs := builder.SegmentsFromPartition([]int{2, 2, 2})
	recs[1].Withdrawn = true
	manifest := activeOnly(recs)
	manifest = append(manifest, report.Reference{RecordID: "r00", AtOffset: 4, Reuse: true, ClaimedLength: 2})
	r, _ := builder.Build(builder.Plan{
		Title:    "sample: middle revocation plus one legal reuse",
		Alphabet: alpha,
		Tape:     tape,
		Records:  recs,
		Manifest: manifest,
	})
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		fatal(err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		fatal(err)
	}
	fmt.Printf("sample report written to %s\n", path)
}

func runVerify(path string) {
	data, err := os.ReadFile(path)
	if err != nil {
		fatal(err)
	}
	out, accepted, err := verifyReport(data)
	if err != nil {
		fatal(err)
	}
	os.Stdout.Write(out)
	if !accepted {
		os.Exit(1)
	}
}

// verifyReport 解析报告并同时运行 A、B 两个验证器，返回 JSON 证书与是否接受。
func verifyReport(data []byte) ([]byte, bool, error) {
	var r report.Report
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, false, err
	}
	va := report.Verify(&r)
	vb := independent.Verify(&r)
	diffs := independent.Compare(va, vb)
	out := struct {
		VerdictA *report.Verdict `json:"verifierA"`
		VerdictB any             `json:"verifierB"`
		Agree    bool            `json:"aBAgree"`
		Diffs    []string        `json:"diffs,omitempty"`
	}{
		VerdictA: va,
		VerdictB: vb,
		Agree:    len(diffs) == 0,
		Diffs:    diffs,
	}
	body, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, false, err
	}
	return append(body, '\n'), va.Accepted && len(diffs) == 0, nil
}

func runExhaustive() {
	st := exhaustive.Run(5, func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, "FAIL: "+format+"\n", args...)
		os.Exit(1)
	})
	fmt.Printf("exhaustive: tapes=%d partitions=%d honest=%d mutants=%d accepted=%d rejected=%d\n",
		st.Tapes, st.Partitions, st.HonestCases, st.Mutants, st.Accepted, st.Rejected)
	fmt.Println("all honest cases accepted, all mutants rejected, verifier A/B agree on every case")
}

func runBig(args []string) {
	fs := flag.NewFlagSet("big", flag.ExitOnError)
	n := fs.Int("n", 1_000_000, "tape length in symbols")
	seg := fs.Int("s", 1_000, "segment size")
	_ = fs.Parse(args)

	fmt.Printf("generating deterministic tape: n=%d symbols, segment size=%d\n", *n, *seg)
	f := bigfixture.Generate(*n, *seg, []byte("ABCD"))
	baseElapsed, baseOK := f.Baseline()
	fmt.Printf("baseline full verification: segments=%d accepted=%v time=%s\n",
		len(f.Report.Records), baseOK, baseElapsed)
	if !baseOK {
		os.Exit(1)
	}

	fmt.Println("\nmutating one symbol in three different segments:")
	fmt.Printf("%-10s %-18s %-22s %-12s %-12s %s\n",
		"segment", "rechecked", "full would recheck", "incr (ms)", "full (ms)", "roots agree / accepted")
	for _, idx := range []int{0, len(f.Report.Records) / 2, len(f.Report.Records) - 1} {
		rec := f.Report.Records[idx]
		sym := f.AlternativeSymbol(f.Report.Tape[rec.Start])
		res := f.MutateAndRecheck(idx, 0, sym)
		fmt.Printf("%-10d %-18d %-22d %-12d %-12d %v / %v\n",
			res.RecordIndex, res.RecheckedSegments, res.TotalSegments,
			res.IncrementalMillis, res.FullVerifyMillis, res.RootsAgree, res.FullAccepted)
		if res.RecheckedSegments != 1 || !res.RootsAgree || !res.FullAccepted {
			os.Exit(1)
		}
	}
	fmt.Printf("\nactual rechecked segments per mutation = 1 (independent of total %d segments)\n",
		len(f.Report.Records))
}

func runDemo() {
	alpha := []byte("01")
	tape := []byte("0110") // 与发布夹具同形：两段 "01"、"10"

	// 1) 诚实合并：按正式次序 [01][10]。
	recs := builder.SegmentsFromPartition([]int{2, 2})
	honest, _ := builder.Build(builder.Plan{Title: "honest ordered merge", Alphabet: alpha, Tape: tape,
		Records: recs, Manifest: inOrder(recs)})
	printCase("1. honest ordered merge", honest)

	// 2) 等长段交换：两段长度相同，互换落点后必须被拒（无序集合无法发现）。
	swapped := clone(honest)
	swapped.Manifest[0].AtOffset, swapped.Manifest[1].AtOffset = 2, 0
	builder.RecomputeRoots(swapped)
	printCase("2. equal-length segments swapped", swapped)

	// 3) 中间撤回：三段带撤回中段，去除影响可逆。
	three := builder.SegmentsFromPartition([]int{2, 2, 2})
	threeTape := []byte("011001")
	three[1].Withdrawn = true
	revoked, _ := builder.Build(builder.Plan{Title: "middle segment revoked", Alphabet: alpha, Tape: threeTape,
		Records: three, Manifest: activeOnly(three)})
	printCase("3. middle revocation (reversible removal)", revoked)

	// 4a) 合法复用：r00 的字节在偏移 4 处再次出现，显式标 reuse。
	reuseRecs := builder.SegmentsFromPartition([]int{2, 2, 2})
	reuseTape := []byte("011001") // 偏移 4 处字节 "01" 与 r00 相同
	reuse, _ := builder.Build(builder.Plan{Title: "legal reuse", Alphabet: alpha, Tape: reuseTape,
		Records: reuseRecs, Manifest: append(inOrder(reuseRecs), report.Reference{
			RecordID: "r00", AtOffset: 4, Reuse: true, ClaimedLength: 2,
		})})
	printCase("4a. legal reuse (same digest, deliberately referenced twice)", reuse)

	// 4b) 重复计数：同一引用不标 reuse 再发一次。
	dup := clone(reuse)
	dup.Manifest = append(dup.Manifest, report.Reference{RecordID: "r00", AtOffset: 4, ClaimedLength: 2})
	builder.RecomputeRoots(dup)
	printCase("4b. duplicate count without reuse flag (must reject)", dup)

	// 5) 标定长度只信正式记录：自报长度被篡改。
	tampered := clone(honest)
	tampered.Manifest[0].ClaimedLength = 99
	builder.RecomputeRoots(tampered)
	printCase("5. claimed length disagrees with official record", tampered)
}

func printCase(title string, r *report.Report) {
	va := report.Verify(r)
	vb := independent.Verify(r)
	diffs := independent.Compare(va, vb)
	fmt.Printf("--- %s ---\n", title)
	fmt.Printf("  accepted: %v | A/B agree: %v\n", va.Accepted, len(diffs) == 0)
	fmt.Printf("  tapeRoot=%s manifestRoot=%s retainedRoot=%s reversibility=%v prefix=%v\n",
		va.TapeRoot, va.ManifestRoot, va.RetainedRoot, va.ReversibilityOK, va.PrefixOK)
	if len(va.SameDigestPairs) > 0 {
		fmt.Printf("  same-digest pairs across different ranges: %v\n", va.SameDigestPairs)
	}
	if va.Stats.LegalReuseCount > 0 || va.Stats.DuplicateCount > 0 {
		fmt.Printf("  legal reuse=%d duplicate count=%d\n", va.Stats.LegalReuseCount, va.Stats.DuplicateCount)
	}
	for _, f := range va.Findings {
		fmt.Printf("  finding: %s %s\n", f.Code, f.Message)
	}
	if len(diffs) > 0 {
		fmt.Printf("  A/B DIFFERENCES: %v\n", diffs)
	}
	fmt.Println()
}

func inOrder(recs []report.Record) []report.Reference {
	var refs []report.Reference
	for _, rec := range recs {
		refs = append(refs, report.Reference{RecordID: rec.ID, AtOffset: rec.Start, ClaimedLength: rec.Length})
	}
	return refs
}

func activeOnly(recs []report.Record) []report.Reference {
	var refs []report.Reference
	for _, rec := range recs {
		if rec.Withdrawn {
			continue
		}
		refs = append(refs, report.Reference{RecordID: rec.ID, AtOffset: rec.Start, ClaimedLength: rec.Length})
	}
	return refs
}

func clone(r *report.Report) *report.Report {
	out := *r
	out.Records = append([]report.Record(nil), r.Records...)
	out.Manifest = append([]report.Reference(nil), r.Manifest...)
	return &out
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}
