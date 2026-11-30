package report

import (
	"fmt"
	"sort"

	"example.com/defensive/task45651/internal/engine"
	"example.com/defensive/task45651/internal/field"
)

// Verify 是验证器 A：以正式记录为信任锚，逐引用核对合并报告，输出判定证书。
//
// 长度标定只来自 Record.Length / Record.Start；Reference.ClaimedLength
// 仅做一致性核对，发现不一致即出 E_LENGTH_MISMATCH，绝不参与位置计算。
func Verify(r *Report) *Verdict {
	v := &Verdict{Findings: []Finding{}}
	add := func(code, msg string, refIdx int, recordID string) {
		v.Findings = append(v.Findings, Finding{Code: code, Message: msg, RefIndex: refIdx, RecordID: recordID})
	}

	tape := []byte(r.Tape)
	if len(tape) != r.TapeLength {
		add(CodeLengthMismatch, fmt.Sprintf("tape byte length %d != declared tapeLength %d", len(tape), r.TapeLength), -1, "")
	}
	eng := engine.New([]byte(r.Alphabet), len(tape))

	// ---- 第 1 遍：正式记录自身的校验值、范围、撤回标记 ----------------------
	byID := make(map[string]*Record, len(r.Records))
	activeRecords := make([]*Record, 0, len(r.Records))
	withdrawnContrib := uint64(0)
	emptyCount := 0
	for i := range r.Records {
		rec := &r.Records[i]
		byID[rec.ID] = rec
		if rec.Length == 0 {
			emptyCount++
		}
		if rec.Start < 0 || rec.Length < 0 || rec.Start+rec.Length > len(tape) {
			add(CodeRangeOutOfTape, fmt.Sprintf("record %s range [%d,%d) outside tape of %d", rec.ID, rec.Start, rec.Start+rec.Length, len(tape)), -1, rec.ID)
			continue
		}
		declared, err := engine.ParseValue(rec.Checksum)
		if err != nil {
			add(CodeBadFieldElement, fmt.Sprintf("record %s checksum: %v", rec.ID, err), -1, rec.ID)
			continue
		}
		actual, err := eng.SegmentDigest(tape[rec.Start : rec.Start+rec.Length])
		if err != nil {
			add(CodeUnknownSymbol, fmt.Sprintf("record %s: %v", rec.ID, err), -1, rec.ID)
			continue
		}
		if actual != declared {
			add(CodeChecksumMismatch, fmt.Sprintf("record %s declared checksum %s != recomputed %s", rec.ID, rec.Checksum, engine.FormatValue(actual)), -1, rec.ID)
		}
		if rec.Withdrawn {
			c, err := eng.SegmentContribution(tape[rec.Start:rec.Start+rec.Length], rec.Start, len(tape))
			if err == nil {
				withdrawnContrib = field.Add(withdrawnContrib, c)
			}
			continue
		}
		activeRecords = append(activeRecords, rec)
	}

	// 活动记录按正式区间排序，构成期望的保留段铺砌次序。
	sort.Slice(activeRecords, func(i, j int) bool { return activeRecords[i].Start < activeRecords[j].Start })
	for i := 1; i < len(activeRecords); i++ {
		prev, cur := activeRecords[i-1], activeRecords[i]
		if cur.Start < prev.Start+prev.Length {
			add(CodeOrderOverlap, fmt.Sprintf("official active records %s and %s overlap", prev.ID, cur.ID), -1, cur.ID)
		}
	}

	// ---- 第 2 遍：合并清单逐引用核对 ---------------------------------------
	type primaryRef struct {
		idx    int
		rec    *Record
		offset int
	}
	primaries := make([]primaryRef, 0, len(r.Manifest))
	seen := make(map[string]int) // recordID -> 首次引用下标
	manifestRoot := uint64(0)
	legalReuse, duplicates := 0, 0

	for idx, ref := range r.Manifest {
		rec, ok := byID[ref.RecordID]
		if !ok {
			add(CodeUnknownRecord, fmt.Sprintf("manifest[%d] references unknown record %q", idx, ref.RecordID), idx, ref.RecordID)
			continue
		}
		// 标定长度只从正式记录获得：自报值不一致即判问题，且不使用自报值。
		if ref.ClaimedLength != rec.Length {
			add(CodeLengthMismatch, fmt.Sprintf("manifest[%d] claimed length %d != official record length %d", idx, ref.ClaimedLength, rec.Length), idx, rec.ID)
		}
		if rec.Withdrawn {
			add(CodeWithdrawnReferenced, fmt.Sprintf("manifest[%d] references withdrawn record %s", idx, rec.ID), idx, rec.ID)
			continue
		}
		if ref.AtOffset < 0 || ref.AtOffset+rec.Length > len(tape) {
			add(CodeRangeOutOfTape, fmt.Sprintf("manifest[%d] placement [%d,%d) outside tape", idx, ref.AtOffset, ref.AtOffset+rec.Length), idx, rec.ID)
			continue
		}
		firstIdx, existed := seen[rec.ID]

		if ref.Reuse {
			// 合法复用：必须是第二次及以后出现，且落在与正式区间不同的偏移，
			// 该偏移处的字节必须与正式记录的字节逐字节相同。
			if !existed {
				add(CodeReuseFirstOccurrence, fmt.Sprintf("manifest[%d] marks first occurrence of %s as reuse", idx, rec.ID), idx, rec.ID)
				continue
			}
			if ref.AtOffset == rec.Start {
				add(CodeDuplicateCount, fmt.Sprintf("manifest[%d] reuses %s at its own official offset %d (double counting)", idx, rec.ID, ref.AtOffset), idx, rec.ID)
				duplicates++
				continue
			}
			official := tape[rec.Start : rec.Start+rec.Length]
			if string(tape[ref.AtOffset:ref.AtOffset+rec.Length]) != string(official) {
				add(CodeReuseBytesDiffer, fmt.Sprintf("manifest[%d] reuse of %s at offset %d has different bytes than the official record", idx, rec.ID, ref.AtOffset), idx, rec.ID)
				continue
			}
			c, err := eng.SegmentContribution(official, ref.AtOffset, len(tape))
			if err != nil {
				add(CodeRangeOutOfTape, err.Error(), idx, rec.ID)
				continue
			}
			manifestRoot = field.Add(manifestRoot, c)
			legalReuse++
			continue
		}

		if existed {
			// 同一记录在未声明复用的情况下再次计数 → 重复计数。
			add(CodeDuplicateCount, fmt.Sprintf("manifest[%d] counts record %s again without reuse flag (first at manifest[%d])", idx, rec.ID, firstIdx), idx, rec.ID)
			duplicates++
			continue
		}
		seen[rec.ID] = idx
		primaries = append(primaries, primaryRef{idx: idx, rec: rec, offset: ref.AtOffset})
	}

	// ---- 第 3 遍：主引用必须按正式区间的次序与活动记录一一对应 --------------
	// 注意：这一遍只产生铺砌/次序问题码；保留根值在下面独立累加，
	// 清单缺陷不得污染“撤回影响被去除后”的数学根值。
	sort.Slice(primaries, func(i, j int) bool { return primaries[i].offset < primaries[j].offset })
	pi := 0
	for _, rec := range activeRecords {
		if pi >= len(primaries) {
			add(CodePartitionBroken, fmt.Sprintf("active record %s has no primary manifest reference", rec.ID), -1, rec.ID)
			break
		}
		p := primaries[pi]
		pi++
		if p.rec.ID != rec.ID || p.offset != rec.Start {
			add(CodeOrderGap, fmt.Sprintf("slot %d: manifest places record %s at offset %d, official order expects %s at %d", pi-1, p.rec.ID, p.offset, rec.ID, rec.Start), p.idx, p.rec.ID)
		}
	}
	for ; pi < len(primaries); pi++ {
		p := primaries[pi]
		add(CodePartitionBroken, fmt.Sprintf("manifest[%d] primary reference %s does not correspond to any active record slot", p.idx, p.rec.ID), p.idx, p.rec.ID)
	}

	// 保留根值只由正式活动记录按各自区间确定，与清单是否完整无关。
	retainedRoot := uint64(0)
	for _, rec := range activeRecords {
		c, err := eng.SegmentContribution(tape[rec.Start:rec.Start+rec.Length], rec.Start, len(tape))
		if err != nil {
			add(CodeRangeOutOfTape, err.Error(), -1, rec.ID)
			continue
		}
		retainedRoot = field.Add(retainedRoot, c)
	}

	// ---- 根值与撤回可逆性 ---------------------------------------------------
	tapeRoot, err := eng.Digest(tape)
	if err != nil {
		add(CodeUnknownSymbol, fmt.Sprintf("full tape digest: %v", err), -1, "")
	}
	manifestRoot = field.Add(manifestRoot, retainedRoot)

	// 撤回可逆：tapeRoot - 撤回贡献 == retainedRoot，再加回去逐位还原。
	afterRemoval := engine.Remove(tapeRoot, withdrawnContrib)
	reversibilityOK := afterRemoval == retainedRoot && engine.Restore(afterRemoval, withdrawnContrib) == tapeRoot
	if !reversibilityOK {
		add(CodeRootMismatch, fmt.Sprintf("revocation not reversible: tapeRoot=%s retainedRoot=%s", engine.FormatValue(tapeRoot), engine.FormatValue(retainedRoot)), -1, "")
	}

	// 前缀同摘要：对每个连续带前缀，“逐符号直接摘要”与“按分段贡献合并”
	// 必须给出同一个值。该恒等式与撤回无关——撤回只决定某段是否进入清单，
	// 这里核对的是引擎层的组合关系本身（拆分/合并不改变根值）。
	prefixOK := checkPrefixIdentity(eng, tape, allRecordPointers(r.Records))

	if declared, perr := engine.ParseValue(r.DeclaredRoot); perr != nil {
		add(CodeBadFieldElement, "declaredRoot: "+perr.Error(), -1, "")
	} else if declared != manifestRoot {
		add(CodeRootMismatch, fmt.Sprintf("declared manifest root %s != recomputed %s", r.DeclaredRoot, engine.FormatValue(manifestRoot)), -1, "")
	}
	if declared, perr := engine.ParseValue(r.DeclaredTapeRoot); perr != nil {
		add(CodeBadFieldElement, "declaredTapeRoot: "+perr.Error(), -1, "")
	} else if declared != tapeRoot {
		add(CodeTapeRootMismatch, fmt.Sprintf("declared tape root %s != recomputed %s", r.DeclaredTapeRoot, engine.FormatValue(tapeRoot)), -1, "")
	}

	// 同摘要出现在不同区间：登记校验值相同但正式区间不同的活动记录对。
	v.SameDigestPairs = sameDigestPairs(activeRecords)

	v.Accepted = len(v.Findings) == 0
	v.TapeRoot = engine.FormatValue(tapeRoot)
	v.ManifestRoot = engine.FormatValue(manifestRoot)
	v.RetainedRoot = engine.FormatValue(retainedRoot)
	v.ReversibilityOK = reversibilityOK
	v.PrefixOK = prefixOK
	v.Stats = Stats{
		RecordCount:       len(r.Records),
		WithdrawnCount:    countWithdrawn(r.Records),
		EmptySegmentCount: emptyCount,
		ReferenceCount:    len(r.Manifest),
		LegalReuseCount:   legalReuse,
		DuplicateCount:    duplicates,
		RecheckedSegments: len(byID),
	}
	return v
}

func allRecordPointers(records []Record) []*Record {
	out := make([]*Record, len(records))
	for i := range records {
		out[i] = &records[i]
	}
	return out
}

// checkPrefixIdentity 在线性时间内核对组合恒等式（同时也是全带铺砌证明）。
//
// 记 prefix[end] = Σ_{i<end} code(tape[i])·B^(n-1-i)（engine 预计算，O(n) 一次）。
// 正式记录（含已撤回记录——撤回是清单层去留，不影响带本身的铺砌）必须满足：
//
//	prefix[end] == 已完全进入前缀的记录贡献和 running
//	             + Σ 跨越 end 的记录 (prefix[end] - prefix[record.Start])
//
// 区间贡献用两个前缀和之差 O(1) 取得，记录按起点排序后双指针单调推进，总 O(n+k)。
// 记录重叠会让某字节被计两次、缺口会漏字节，恒等式随即失败。
func checkPrefixIdentity(eng *engine.Engine, tape []byte, all []*Record) bool {
	prefix, err := eng.PrefixSums(tape)
	if err != nil {
		return false
	}
	n := len(tape)
	ordered := append([]*Record(nil), all...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Start < ordered[j].Start })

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
		combined := running
		for i := k; i < j; i++ { // 跨越 end 的记录：只取 [Start,end) 一截
			combined = field.Add(combined, field.Sub(prefix[end], prefix[ordered[i].Start]))
		}
		if combined != prefix[end] {
			return false
		}
	}
	return true
}

func countWithdrawn(records []Record) int {
	n := 0
	for i := range records {
		if records[i].Withdrawn {
			n++
		}
	}
	return n
}

func sameDigestPairs(active []*Record) [][]string {
	var pairs [][]string
	for i := 0; i < len(active); i++ {
		for j := i + 1; j < len(active); j++ {
			if active[i].Checksum == active[j].Checksum &&
				(active[i].Start != active[j].Start || active[i].Length != active[j].Length) {
				pairs = append(pairs, []string{active[i].ID, active[j].ID})
			}
		}
	}
	return pairs
}
