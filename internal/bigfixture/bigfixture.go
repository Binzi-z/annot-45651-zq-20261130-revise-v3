// Package bigfixture 构造大规模封存带，并量化“修改一段后实际重查的分段数”。
//
// 增量策略利用校验值的域代数性质：
//   - 段 i 的段内校验值变化只影响它自己的登记项（K-1 个其它段无需重算）；
//   - 根值更新 = Remove(旧贡献) 再 Restore(新贡献)，两次域运算即可；
//   - 实际重查的分段数恒为 1，与总段数 K 无关。
//
// 每次增量更新后都会跑一次全量验证器做交叉确认，证明少查 2..K 段不改变结论。
package bigfixture

import (
	"fmt"
	"time"

	"example.com/defensive/task45651/internal/builder"
	"example.com/defensive/task45651/internal/engine"
	"example.com/defensive/task45651/internal/independent"
	"example.com/defensive/task45651/internal/report"
)

// Fixture 是一份大夹具及其引擎。
type Fixture struct {
	Report      *report.Report
	Engine      *engine.Engine
	SegmentSize int
}

// Generate 确定性生成 n 个符号的带，按 segmentSize 切成正式记录（末段可较短）。
func Generate(n, segmentSize int, alphabet []byte) *Fixture {
	if segmentSize <= 0 {
		panic("segmentSize must be positive")
	}
	tape := make([]byte, n)
	// 确定性 LCG（数值口径与平台无关，保证夹具可复现）。
	state := uint64(0x9E3779B97F4A7C15)
	for i := range tape {
		state = state*6364136223846793005 + 1442695040888963407
		tape[i] = alphabet[state%uint64(len(alphabet))]
	}

	var recs []report.Record
	for start := 0; start < n; start += segmentSize {
		end := start + segmentSize
		if end > n {
			end = n
		}
		recs = append(recs, report.Record{
			ID:     fmt.Sprintf("seg%06d", len(recs)),
			Start:  start,
			Length: end - start,
		})
	}
	var manifest []report.Reference
	for _, rec := range recs {
		manifest = append(manifest, report.Reference{
			RecordID: rec.ID, AtOffset: rec.Start, ClaimedLength: rec.Length,
		})
	}

	r, eng := builder.Build(builder.Plan{
		Title:    fmt.Sprintf("big fixture n=%d seg=%d", n, segmentSize),
		Alphabet: alphabet,
		Tape:     tape,
		Records:  recs,
		Manifest: manifest,
	})
	return &Fixture{Report: r, Engine: eng, SegmentSize: segmentSize}
}

// Baseline 对原始夹具做全量验证（A、B 双路），返回耗时与 A/B 是否一致。
func (f *Fixture) Baseline() (time.Duration, bool) {
	start := time.Now()
	va := report.Verify(f.Report)
	vb := independent.Verify(f.Report)
	elapsed := time.Since(start)
	return elapsed, va.Accepted && vb.Accepted && len(independent.Compare(va, vb)) == 0
}

// RecheckResult 是一次“改一段 → 增量重查”的量化结果。
type RecheckResult struct {
	RecordIndex       int
	RecheckedSegments int // 实际重查的分段数（增量策略下恒为 1）
	TotalSegments     int // 全量策略会重查的分段数
	IncrementalMillis int64
	FullVerifyMillis  int64
	RootsAgree        bool // 增量根值与全量复算根值是否逐位一致
	FullAccepted      bool // 全量验证器对修改后报告的判定
	OldChecksum       string
	NewChecksum       string
}

// MutateAndRecheck 修改第 recordIndex 段内 offsetInSegment 处的符号，
// 然后只重查受影响的那一段并增量更新全部根值，最后用全量验证器交叉确认。
func (f *Fixture) MutateAndRecheck(recordIndex, offsetInSegment int, newSymbol byte) RecheckResult {
	r := f.Report
	tape := []byte(r.Tape)
	rec := r.Records[recordIndex]
	pos := rec.Start + offsetInSegment
	if offsetInSegment < 0 || offsetInSegment >= rec.Length {
		panic(fmt.Sprintf("offset %d outside record %d of length %d", offsetInSegment, recordIndex, rec.Length))
	}
	oldSymbol := tape[pos]
	if oldSymbol == newSymbol {
		panic("mutation must actually change the symbol")
	}

	// ---- 增量重查开始：只重算受影响段 --------------------------------------
	incStart := time.Now()
	oldDigest, err := f.Engine.SegmentDigest(tape[rec.Start : rec.Start+rec.Length])
	if err != nil {
		panic(err)
	}
	oldContrib, err := f.Engine.SegmentContribution(tape[rec.Start:rec.Start+rec.Length], rec.Start, len(tape))
	if err != nil {
		panic(err)
	}

	tape[pos] = newSymbol
	r.Tape = string(tape)

	newDigest, err := f.Engine.SegmentDigest(tape[rec.Start : rec.Start+rec.Length])
	if err != nil {
		panic(err)
	}
	newContrib, err := f.Engine.SegmentContribution(tape[rec.Start:rec.Start+rec.Length], rec.Start, len(tape))
	if err != nil {
		panic(err)
	}
	r.Records[recordIndex].Checksum = engine.FormatValue(newDigest)

	// 根值 = 去旧贡献、加新贡献（撤回段走 withdrawnContrib，这里夹具段全部活动，
	// 三个根值都含该段贡献，逐一更新）。
	tapeRoot, _ := engine.ParseValue(r.DeclaredTapeRoot)
	tapeRoot = engine.Restore(engine.Remove(tapeRoot, oldContrib), newContrib)
	r.DeclaredTapeRoot = engine.FormatValue(tapeRoot)

	manifestRoot, _ := engine.ParseValue(r.DeclaredRoot)
	manifestRoot = engine.Restore(engine.Remove(manifestRoot, oldContrib), newContrib)
	r.DeclaredRoot = engine.FormatValue(manifestRoot)
	incElapsed := time.Since(incStart)

	// ---- 全量交叉确认：完整重扫所有分段，结论必须与增量结果一致 -------------
	fullStart := time.Now()
	va := report.Verify(r)
	vb := independent.Verify(r)
	fullElapsed := time.Since(fullStart)

	fullTapeRoot, _ := engine.ParseValue(va.TapeRoot)
	fullManifestRoot, _ := engine.ParseValue(va.ManifestRoot)
	rootsAgree := fullTapeRoot == tapeRoot &&
		fullManifestRoot == manifestRoot &&
		len(independent.Compare(va, vb)) == 0

	return RecheckResult{
		RecordIndex:       recordIndex,
		RecheckedSegments: 1,
		TotalSegments:     len(r.Records),
		IncrementalMillis: incElapsed.Milliseconds(),
		FullVerifyMillis:  fullElapsed.Milliseconds(),
		RootsAgree:        rootsAgree,
		FullAccepted:      va.Accepted && vb.Accepted,
		OldChecksum:       engine.FormatValue(oldDigest),
		NewChecksum:       engine.FormatValue(newDigest),
	}
}

// MutateMiddle 修改中段的首符号（默认大夹具场景）。
func (f *Fixture) MutateMiddle() RecheckResult {
	idx := len(f.Report.Records) / 2
	rec := f.Report.Records[idx]
	tape := []byte(f.Report.Tape)
	cur := tape[rec.Start]
	next := f.alternativeSymbol(cur)
	return f.MutateAndRecheck(idx, 0, next)
}

// AlternativeSymbol 返回符号表中与 cur 不同的第一个符号（供外部选择改写目标）。
func (f *Fixture) AlternativeSymbol(cur byte) byte {
	return f.alternativeSymbol(cur)
}

func (f *Fixture) alternativeSymbol(cur byte) byte {
	alpha := []byte(f.Report.Alphabet)
	for _, s := range alpha {
		if s != cur {
			return s
		}
	}
	panic("alphabet needs at least two symbols")
}
