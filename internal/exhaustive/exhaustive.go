// Package exhaustive 用短符号带穷举所有切分，并对每份诚实报告施加一系列
// 篡改/撤回/重排/复用变体，逐例比对验证器 A 与独立验证器 B 的结论。
package exhaustive

import (
	"example.com/defensive/task45651/internal/builder"
	"example.com/defensive/task45651/internal/engine"
	"example.com/defensive/task45651/internal/field"
	"example.com/defensive/task45651/internal/report"
)

// Stats 汇总穷举规模。
type Stats struct {
	Tapes       int
	Partitions  int
	HonestCases int
	Mutants     int
	Rejected    int
	Accepted    int
}

// Run 执行完整穷举，任何 A/B 不一致或误判都通过 fail 上报。
func Run(maxTapeLen int, fail func(format string, args ...any)) Stats {
	st := Stats{}
	alpha := []byte("AB")

	// n=0 的空带单独处理。
	st.Tapes++
	emptyReport, _ := builder.Build(builder.Plan{
		Title: "empty tape", Alphabet: alpha, Tape: []byte{},
		Records:  []report.Record{},
		Manifest: []report.Reference{},
	})
	st.HonestCases++
	mustAgree(emptyReport, true, fail, &st)

	for n := 1; n <= maxTapeLen; n++ {
		for tapeBits := 0; tapeBits < (1 << n); tapeBits++ {
			tape := make([]byte, n)
			for i := 0; i < n; i++ {
				if tapeBits&(1<<i) != 0 {
					tape[i] = 'B'
				} else {
					tape[i] = 'A'
				}
			}
			st.Tapes++

			// 切分 = n-1 个切点的任意子集（含空段：相邻切点或端点处长度为 0）。
			for cutMask := 0; cutMask < (1 << max(0, n-1)); cutMask++ {
				st.Partitions++
				lengths := partitionLengths(n, cutMask)
				baseRecs := builder.SegmentsFromPartition(lengths)

				// 1) 诚实报告：全部保留、按次序引用，必须被 A、B 同时接受。
				honest := manifestInOrder(baseRecs, nil)
				r, _ := builder.Build(builder.Plan{
					Title: "honest", Alphabet: alpha, Tape: tape,
					Records: cloneRecs(baseRecs), Manifest: honest,
				})
				st.HonestCases++
				mustAgree(r, true, fail, &st)
				assertPrefixAndRoots(r, fail)

				// 2) 撤回子集（段数少则穷举全部子集；否则只撤回中段）。
				revokeSets := revokeSubsets(len(baseRecs))
				for _, revoked := range revokeSets {
					recs := cloneRecs(baseRecs)
					revokeMask := map[int]bool{}
					for _, idx := range revoked {
						recs[idx].Withdrawn = true
						revokeMask[idx] = true
					}
					rr, _ := builder.Build(builder.Plan{
						Title: "revocation", Alphabet: alpha, Tape: tape,
						Records: recs, Manifest: manifestInOrder(recs, revokeMask),
					})
					st.HonestCases++
					mustAgree(rr, true, fail, &st)
					assertRevocation(rr, fail)
				}

				// 3) 等长段交换：只交换长度相同的相邻/任意段对，落点始终在带内，
				//    干净地暴露“不能只比较无序校验值集合”的次序问题。
				for _, pair := range equalLengthSwaps(len(baseRecs), baseRecs) {
					bad := swappedManifest(baseRecs, pair[0], pair[1])
					rr, _ := builder.Build(builder.Plan{
						Title: "equal-length swap", Alphabet: alpha, Tape: tape,
						Records: cloneRecs(baseRecs), Manifest: bad,
					})
					st.Mutants++
					mustRejectWith(rr, report.CodeOrderGap, fail, &st)
				}

				// 4) 篡改族：A 必须拒绝且 A/B 问题码多重集一致。
				st.Mutants += runTamperFamily(tape, alpha, baseRecs, fail, &st)
			}
		}
	}

	// 5) 复用/同摘要专项：构造含重复内容的带，覆盖合法复用与全部复用违规。
	runReuseCases(fail, &st)
	return st
}

// runTamperFamily 对一份诚实报告施加各类单点篡改。
func runTamperFamily(tape, alpha []byte, baseRecs []report.Record, fail func(string, ...any), st *Stats) int {
	mutants := 0
	honest, _ := builder.Build(builder.Plan{
		Title: "tamper base", Alphabet: alpha, Tape: tape,
		Records: cloneRecs(baseRecs), Manifest: manifestInOrder(baseRecs, nil),
	})

	// 4a. 改写一个带符号（改成字母表外符号 → 未知符号；改成另一声明符号 → 校验值不符）。
	for pos := range tape {
		m := cloneReport(honest)
		b := []byte(m.Tape)
		if b[pos] == 'A' {
			b[pos] = 'C' // 未声明符号
		} else {
			b[pos] = 'A' // 已声明但内容变了
		}
		m.Tape = string(b)
		mutants++
		mustReject(m, fail, st)
	}
	// 4b. 破坏一条正式校验值（域内 ±1，保证是合法域元素且与原值不同）。
	for i := range honest.Records {
		m := cloneReport(honest)
		m.Records[i].Checksum = fieldBump(m.Records[i].Checksum)
		mutants++
		mustRejectWith(m, report.CodeChecksumMismatch, fail, st)
	}
	// 4c. 自报长度与正式记录不符（长度标定不得信任自报值）。
	for i := range honest.Manifest {
		m := cloneReport(honest)
		m.Manifest[i].ClaimedLength++
		mutants++
		mustRejectWith(m, report.CodeLengthMismatch, fail, st)
	}
	// 4d/e. 根值谎报（同样在域内扰动）。
	m := cloneReport(honest)
	m.DeclaredRoot = fieldBump(m.DeclaredRoot)
	mutants++
	mustRejectWith(m, report.CodeRootMismatch, fail, st)

	m = cloneReport(honest)
	m.DeclaredTapeRoot = fieldBump(m.DeclaredTapeRoot)
	mutants++
	mustRejectWith(m, report.CodeTapeRootMismatch, fail, st)

	// 4f. 引用不存在的记录。
	m = cloneReport(honest)
	m.Manifest = append(m.Manifest, report.Reference{RecordID: "ghost", AtOffset: 0, ClaimedLength: 1})
	mutants++
	mustRejectWith(m, report.CodeUnknownRecord, fail, st)

	return mutants
}

// runReuseCases 覆盖：同摘要不同区间、合法复用、重复计数、伪复用。
func runReuseCases(fail func(string, ...any), st *Stats) {
	alpha := []byte("AB")

	// 带 "ABAB"，切 [AB][AB]：两段登记校验值相同但区间不同。
	tape := []byte("ABAB")
	recs := builder.SegmentsFromPartition([]int{2, 2})
	honest, _ := builder.Build(builder.Plan{
		Title: "same digest different ranges", Alphabet: alpha, Tape: tape,
		Records: recs, Manifest: manifestInOrder(recs, nil),
	})
	st.HonestCases++
	mustAgree(honest, true, fail, st)
	if len(honest.Records) < 2 || len(report.Verify(honest).SameDigestPairs) != 1 {
		fail("expected one same-digest pair across different ranges")
	}

	// 合法复用：r00 在偏移 2 处再引用一次（字节同为 "AB"），必须接受并计数。
	withReuse := cloneReport(honest)
	withReuse.Manifest = append(withReuse.Manifest, report.Reference{
		RecordID: "r00", AtOffset: 2, Reuse: true, ClaimedLength: 2,
	})
	builder.RecomputeRoots(withReuse)
	st.HonestCases++
	va := mustAgree(withReuse, true, fail, st)
	if va.Stats.LegalReuseCount != 1 {
		fail("legal reuse not counted: %+v", va.Stats)
	}

	// 重复计数：同一引用再发一次且不标 reuse。
	dup := cloneReport(withReuse)
	dup.Manifest = append(dup.Manifest, report.Reference{
		RecordID: "r00", AtOffset: 2, ClaimedLength: 2,
	})
	builder.RecomputeRoots(dup)
	st.Mutants++
	mustRejectWith(dup, report.CodeDuplicateCount, fail, st)

	// 复用标在首次出现上。
	badFirst := cloneReport(honest)
	badFirst.Manifest[0].Reuse = true
	builder.RecomputeRoots(badFirst)
	st.Mutants++
	mustRejectWith(badFirst, report.CodeReuseFirstOccurrence, fail, st)

	// 在自己的正式偏移上标 reuse = 变相重复计数。
	badSelf := cloneReport(honest)
	badSelf.Manifest = append(badSelf.Manifest, report.Reference{
		RecordID: "r00", AtOffset: 0, Reuse: true, ClaimedLength: 2,
	})
	builder.RecomputeRoots(badSelf)
	st.Mutants++
	mustRejectWith(badSelf, report.CodeDuplicateCount, fail, st)

	// 复用落点字节不同：r00="AB" 放到偏移 1 处读到 "BA"。
	badBytes := cloneReport(honest)
	badBytes.Manifest = append(badBytes.Manifest, report.Reference{
		RecordID: "r00", AtOffset: 1, Reuse: true, ClaimedLength: 2,
	})
	builder.RecomputeRoots(badBytes)
	st.Mutants++
	mustRejectWith(badBytes, report.CodeReuseBytesDiffer, fail, st)

	// 引用已撤回记录。
	withdrawn := cloneReport(honest)
	withdrawn.Records[0].Withdrawn = true
	withdrawn.Manifest = withdrawn.Manifest[1:]
	builder.RecomputeRoots(withdrawn)
	ghost := cloneReport(withdrawn)
	ghost.Manifest = append(ghost.Manifest, report.Reference{
		RecordID: "r00", AtOffset: 0, ClaimedLength: 2,
	})
	builder.RecomputeRoots(ghost)
	st.Mutants++
	mustRejectWith(ghost, report.CodeWithdrawnReferenced, fail, st)
}

// ---------- 小工具 ----------

func partitionLengths(n, cutMask int) []int {
	var lengths []int
	prev := 0
	for c := 1; c < n; c++ {
		if cutMask&(1<<(c-1)) != 0 {
			lengths = append(lengths, c-prev)
			prev = c
		}
	}
	lengths = append(lengths, n-prev)
	return lengths
}

func revokeSubsets(k int) [][]int {
	if k <= 3 {
		sets := make([][]int, 0, 1<<k)
		for mask := 0; mask < (1 << k); mask++ {
			var s []int
			for i := 0; i < k; i++ {
				if mask&(1<<i) != 0 {
					s = append(s, i)
				}
			}
			sets = append(sets, s)
		}
		return sets
	}
	// 段数多时只撤回中间段（边界两侧都有保留段），外加不撤回。
	mid := k / 2
	return [][]int{nil, {mid}}
}

// equalLengthSwaps 返回所有长度相同的段对 (i,j)。
func equalLengthSwaps(k int, recs []report.Record) [][2]int {
	var pairs [][2]int
	for i := 0; i < k; i++ {
		for j := i + 1; j < k; j++ {
			if recs[i].Length == recs[j].Length && recs[i].Length > 0 {
				pairs = append(pairs, [2]int{i, j})
			}
		}
	}
	return pairs
}

// swappedManifest 交换清单中 i、j 两条引用的落点（记录 ID 与内容不变，只换位置）。
func swappedManifest(recs []report.Record, i, j int) []report.Reference {
	honest := manifestInOrder(recs, nil)
	refs := make([]report.Reference, len(honest))
	copy(refs, honest)
	refs[i].AtOffset, refs[j].AtOffset = refs[j].AtOffset, refs[i].AtOffset
	return refs
}

func manifestInOrder(recs []report.Record, revoked map[int]bool) []report.Reference {
	var refs []report.Reference
	for i, rec := range recs {
		if revoked != nil && revoked[i] {
			continue
		}
		if rec.Withdrawn {
			continue
		}
		refs = append(refs, report.Reference{
			RecordID: rec.ID, AtOffset: rec.Start, ClaimedLength: rec.Length,
		})
	}
	return refs
}

func cloneRecs(recs []report.Record) []report.Record {
	out := make([]report.Record, len(recs))
	copy(out, recs)
	return out
}

func cloneReport(r *report.Report) *report.Report {
	out := *r
	out.Records = cloneRecs(r.Records)
	out.Manifest = append([]report.Reference(nil), r.Manifest...)
	return &out
}

// fieldBump 在 GF(P) 内把域元素加 1（P-1 回绕到 0），保证结果仍是合法域元素。
func fieldBump(s string) string {
	v, err := engine.ParseValue(s)
	if err != nil {
		panic(err)
	}
	if v+1 >= field.P {
		v = 0
	} else {
		v++
	}
	return engine.FormatValue(v)
}
