// Package independent 是验证器 B：与 report.Verify（验证器 A）完全独立的第二实现。
//
// 它不调用 report.Verify，只共享数据结构、问题码常量和底层 engine/field 运算；
// 核对流程（记录扫描、清单重放、铺砌判定、根值复算、前缀恒等式、撤回可逆）
// 全部在这里重新实现一遍，用于交叉证伪 A 的结论。
package independent

import (
	"fmt"
	"sort"

	"example.com/defensive/task45651/internal/engine"
	"example.com/defensive/task45651/internal/field"
	"example.com/defensive/task45651/internal/report"
)

// Verdict 是 B 自己的证书结构。
type Verdict struct {
	Accepted          bool
	Codes             []string // 问题码多重集（已排序），便于与 A 逐条比对
	TapeRoot          uint64
	ManifestRoot      uint64
	RetainedRoot      uint64
	ReversibilityOK   bool
	PrefixOK          bool
	LegalReuseCount   int
	DuplicateCount    int
	RecheckedSegments int
	SameDigestPairs   [][]string
}

// Verify 独立重放一份合并报告。
func Verify(r *report.Report) *Verdict {
	codes := []string{}
	flag := func(code string) { codes = append(codes, code) }

	tape := []byte(r.Tape)
	eng := engine.New([]byte(r.Alphabet), len(tape))
	if len(tape) != r.TapeLength {
		flag(report.CodeLengthMismatch)
	}

	// --- 独立第 1 步：不看清单，只按正式记录重扫带 ---------------------------
	recByID := map[string]*report.Record{}
	var active, allValid []*report.Record
	withdrawnSum := uint64(0)
	for i := range r.Records {
		rec := &r.Records[i]
		recByID[rec.ID] = rec
		inTape := rec.Start >= 0 && rec.Length >= 0 && rec.Start+rec.Length <= len(tape)
		if !inTape {
			flag(report.CodeRangeOutOfTape)
			continue
		}
		allValid = append(allValid, rec)
		want, perr := engine.ParseValue(rec.Checksum)
		if perr != nil {
			flag(report.CodeBadFieldElement)
			continue
		}
		got, derr := eng.SegmentDigest(tape[rec.Start : rec.Start+rec.Length])
		if derr != nil {
			flag(report.CodeUnknownSymbol)
			continue
		}
		if got != want {
			flag(report.CodeChecksumMismatch)
		}
		if rec.Withdrawn {
			c, _ := eng.SegmentContribution(tape[rec.Start:rec.Start+rec.Length], rec.Start, len(tape))
			withdrawnSum = field.Add(withdrawnSum, c)
			continue
		}
		active = append(active, rec)
	}
	sort.Slice(active, func(a, b int) bool { return active[a].Start < active[b].Start })
	for i := 1; i < len(active); i++ {
		if active[i].Start < active[i-1].Start+active[i-1].Length {
			flag(report.CodeOrderOverlap)
		}
	}

	// --- 独立第 2 步：自己重放清单，区分主引用/复用/重复计数 -----------------
	firstSeen := map[string]int{}
	type slot struct {
		rec    *report.Record
		offset int
	}
	var primaries []slot
	reuseSum := uint64(0)
	reuseCnt, dupCnt := 0, 0

	for mi, ref := range r.Manifest {
		rec, known := recByID[ref.RecordID]
		if !known {
			flag(report.CodeUnknownRecord)
			continue
		}
		if ref.ClaimedLength != rec.Length {
			flag(report.CodeLengthMismatch)
		}
		if rec.Withdrawn {
			flag(report.CodeWithdrawnReferenced)
			continue
		}
		if ref.AtOffset < 0 || ref.AtOffset+rec.Length > len(tape) {
			flag(report.CodeRangeOutOfTape)
			continue
		}
		_, seenBefore := firstSeen[rec.ID]
		switch {
		case ref.Reuse && !seenBefore:
			flag(report.CodeReuseFirstOccurrence)
		case ref.Reuse && ref.AtOffset == rec.Start:
			flag(report.CodeDuplicateCount)
			dupCnt++
		case ref.Reuse:
			if string(tape[ref.AtOffset:ref.AtOffset+rec.Length]) !=
				string(tape[rec.Start:rec.Start+rec.Length]) {
				flag(report.CodeReuseBytesDiffer)
				continue
			}
			c, _ := eng.SegmentContribution(tape[rec.Start:rec.Start+rec.Length], ref.AtOffset, len(tape))
			reuseSum = field.Add(reuseSum, c)
			reuseCnt++
		case seenBefore:
			flag(report.CodeDuplicateCount)
			dupCnt++
		default:
			firstSeen[rec.ID] = mi
			primaries = append(primaries, slot{rec: rec, offset: ref.AtOffset})
		}
	}

	// --- 独立第 3 步：主引用与活动记录的铺砌/次序必须一一对应 ----------------
	// 计数口径与验证器 A 严格对齐：每个错位槽一条 ORDER_GAP，
	// 每个缺失/多余的主引用各一条 PARTITION_BROKEN。
	sort.Slice(primaries, func(a, b int) bool { return primaries[a].offset < primaries[b].offset })
	retained := uint64(0)
	pi := 0
	for _, rec := range active {
		if pi >= len(primaries) {
			flag(report.CodePartitionBroken)
			break
		}
		p := primaries[pi]
		pi++
		if p.rec.ID != rec.ID || p.offset != rec.Start {
			flag(report.CodeOrderGap)
		}
	}
	for ; pi < len(primaries); pi++ {
		flag(report.CodePartitionBroken)
	}
	for _, rec := range active {
		c, err := eng.SegmentContribution(tape[rec.Start:rec.Start+rec.Length], rec.Start, len(tape))
		if err != nil {
			flag(report.CodeRangeOutOfTape)
			continue
		}
		retained = field.Add(retained, c)
	}

	// --- 独立第 4 步：根值、撤回可逆、前缀恒等式 -----------------------------
	tapeRoot, err := eng.Digest(tape)
	if err != nil {
		flag(report.CodeUnknownSymbol)
	}
	manifestRoot := field.Add(retained, reuseSum)

	afterRemove := engine.Remove(tapeRoot, withdrawnSum)
	reversibility := afterRemove == retained &&
		engine.Restore(afterRemove, withdrawnSum) == tapeRoot
	if !reversibility {
		flag(report.CodeRootMismatch)
	}

	prefix := prefixIdentity(eng, tape, allValid)
	// 前缀恒等式是引擎层数学性质，只作为证书标志位暴露，不单独产生问题码
	//（与验证器 A 保持同一判定口径）。

	if declared, perr := engine.ParseValue(r.DeclaredRoot); perr != nil {
		flag(report.CodeBadFieldElement)
	} else if declared != manifestRoot {
		flag(report.CodeRootMismatch)
	}
	if declared, perr := engine.ParseValue(r.DeclaredTapeRoot); perr != nil {
		flag(report.CodeBadFieldElement)
	} else if declared != tapeRoot {
		flag(report.CodeTapeRootMismatch)
	}

	sort.Strings(codes)
	return &Verdict{
		Accepted:          len(codes) == 0,
		Codes:             codes,
		TapeRoot:          tapeRoot,
		ManifestRoot:      manifestRoot,
		RetainedRoot:      retained,
		ReversibilityOK:   reversibility,
		PrefixOK:          prefix,
		LegalReuseCount:   reuseCnt,
		DuplicateCount:    dupCnt,
		RecheckedSegments: len(recByID),
		SameDigestPairs:   digestPairs(active),
	}
}

// prefixIdentity 用自己的双指针扫描重证前缀恒等式，不调用 report 包的任何函数。
// 与 report.checkPrefixIdentity 同一 O(n+k) 算法、同一数学口径：
// 全部正式记录（含撤回）在整带绝对权重下必须逐前缀重放出带的前缀和，
// 重叠会重复计数、缺口会漏计数，二者都使恒等式失败。
func prefixIdentity(eng *engine.Engine, tape []byte, all []*report.Record) bool {
	prefix, err := eng.PrefixSums(tape)
	if err != nil {
		return false
	}
	n := len(tape)
	ordered := append([]*report.Record(nil), all...)
	sort.Slice(ordered, func(a, b int) bool { return ordered[a].Start < ordered[b].Start })

	running := uint64(0)
	j, k := 0, 0
	for end := 1; end <= n; end++ {
		for j < len(ordered) && ordered[j].Start < end {
			j++
		}
		for k < j && ordered[k].Start+ordered[k].Length <= end {
			rec := ordered[k]
			running = field.Add(running, field.Sub(prefix[rec.Start+rec.Length], prefix[rec.Start]))
			k++
		}
		got := running
		for i := k; i < j; i++ {
			got = field.Add(got, field.Sub(prefix[end], prefix[ordered[i].Start]))
		}
		if got != prefix[end] {
			return false
		}
	}
	return true
}

func digestPairs(active []*report.Record) [][]string {
	var pairs [][]string
	for i := 0; i < len(active); i++ {
		for j := i + 1; j < len(active); j++ {
			a, b := active[i], active[j]
			if a.Checksum == b.Checksum && (a.Start != b.Start || a.Length != b.Length) {
				pairs = append(pairs, []string{a.ID, b.ID})
			}
		}
	}
	return pairs
}

// Compare 逐字段比对 A、B 两份证书，返回不一致项的描述（空切片表示完全一致）。
func Compare(a *report.Verdict, b *Verdict) []string {
	var diffs []string
	if a.Accepted != b.Accepted {
		diffs = append(diffs, fmt.Sprintf("accepted: A=%v B=%v", a.Accepted, b.Accepted))
	}
	aCodes := make([]string, 0, len(a.Findings))
	for _, f := range a.Findings {
		aCodes = append(aCodes, f.Code)
	}
	sort.Strings(aCodes)
	if fmt.Sprint(aCodes) != fmt.Sprint(b.Codes) {
		diffs = append(diffs, fmt.Sprintf("finding codes: A=%v B=%v", aCodes, b.Codes))
	}
	if a.TapeRoot != engine.FormatValue(b.TapeRoot) {
		diffs = append(diffs, "tape root differs")
	}
	if a.ManifestRoot != engine.FormatValue(b.ManifestRoot) {
		diffs = append(diffs, "manifest root differs")
	}
	if a.RetainedRoot != engine.FormatValue(b.RetainedRoot) {
		diffs = append(diffs, "retained root differs")
	}
	if a.ReversibilityOK != b.ReversibilityOK || a.PrefixOK != b.PrefixOK {
		diffs = append(diffs, "reversibility/prefix flags differ")
	}
	if a.Stats.LegalReuseCount != b.LegalReuseCount || a.Stats.DuplicateCount != b.DuplicateCount {
		diffs = append(diffs, "reuse/duplicate counters differ")
	}
	if a.Stats.RecheckedSegments != b.RecheckedSegments {
		diffs = append(diffs, "rechecked segment count differs")
	}
	if fmt.Sprint(a.SameDigestPairs) != fmt.Sprint(b.SameDigestPairs) {
		diffs = append(diffs, "same-digest pairs differ")
	}
	return diffs
}
