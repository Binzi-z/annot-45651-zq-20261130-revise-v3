// Package builder 按“正式记录 + 清单计划”构造一份完整的合并报告，
// 所有校验值都由 engine 正式计算，保证构造出的诚实报告必然通过验证。
package builder

import (
	"fmt"

	"example.com/defensive/task45651/internal/engine"
	"example.com/defensive/task45651/internal/field"
	"example.com/defensive/task45651/internal/report"
)

// Plan 描述一次构造。
type Plan struct {
	Title    string
	Alphabet []byte
	Tape     []byte
	Records  []report.Record    // Start/Length/Withdrawn/ID 由调用方给定，Checksum 自动填
	Manifest []report.Reference // RecordID/AtOffset/Reuse 由调用方给定，ClaimedLength 自动填
}

// Build 生成报告，自动填写分段校验值、自报长度与两个根值。
func Build(p Plan) (*report.Report, *engine.Engine) {
	eng := engine.New(p.Alphabet, len(p.Tape))
	records := make([]report.Record, len(p.Records))
	copy(records, p.Records)
	for i := range records {
		rec := &records[i]
		sum, err := eng.SegmentDigest(p.Tape[rec.Start : rec.Start+rec.Length])
		if err != nil {
			panic(fmt.Sprintf("builder: %v", err))
		}
		rec.Checksum = engine.FormatValue(sum)
	}

	manifest := make([]report.Reference, len(p.Manifest))
	copy(manifest, p.Manifest)
	for i := range manifest {
		ref := &manifest[i]
		for _, rec := range records {
			if rec.ID == ref.RecordID {
				ref.ClaimedLength = rec.Length
				break
			}
		}
	}

	tapeRoot, _ := eng.Digest(p.Tape)
	manifestRoot := uint64(0)
	byID := map[string]report.Record{}
	for _, rec := range records {
		byID[rec.ID] = rec
	}
	for _, ref := range manifest {
		rec := byID[ref.RecordID]
		// 篡改型清单可能故意越界放置；跳过其根值贡献，由验证器出问题码。
		if ref.AtOffset < 0 || ref.AtOffset+rec.Length > len(p.Tape) {
			continue
		}
		c, err := eng.SegmentContribution(p.Tape[rec.Start:rec.Start+rec.Length], ref.AtOffset, len(p.Tape))
		if err != nil {
			panic(fmt.Sprintf("builder manifest: %v", err))
		}
		manifestRoot = field.Add(manifestRoot, c)
	}

	return &report.Report{
		Title:            p.Title,
		Alphabet:         string(p.Alphabet),
		Tape:             string(p.Tape),
		TapeLength:       len(p.Tape),
		Records:          records,
		Manifest:         manifest,
		DeclaredRoot:     engine.FormatValue(manifestRoot),
		DeclaredTapeRoot: engine.FormatValue(tapeRoot),
	}, eng
}

// SegmentsFromPartition 按切点（段长序列）生成正式记录骨架（未撤回、未引用）。
func SegmentsFromPartition(lengths []int) []report.Record {
	recs := make([]report.Record, len(lengths))
	offset := 0
	for i, l := range lengths {
		recs[i] = report.Record{ID: fmt.Sprintf("r%02d", i), Start: offset, Length: l}
		offset += l
	}
	return recs
}

// RecomputeRoots 在手工篡改过清单/记录后，按当前磁带重算两个根值，
// 让单点篡改只触发它对应的那一类问题，不被无关根值告警掩盖。
// 引用了不存在或已撤回记录、或越界放置的清单条目会被跳过。
func RecomputeRoots(r *report.Report) {
	eng := engine.New([]byte(r.Alphabet), r.TapeLength)
	tape := []byte(r.Tape)
	byID := map[string]report.Record{}
	for _, rec := range r.Records {
		byID[rec.ID] = rec
	}
	root := uint64(0)
	for _, ref := range r.Manifest {
		rec, ok := byID[ref.RecordID]
		if !ok || rec.Withdrawn {
			continue
		}
		if ref.AtOffset < 0 || ref.AtOffset+rec.Length > len(tape) {
			continue
		}
		// 记录自身区间也必须在带内，否则切片会越界（验证器会另出范围问题码）。
		if rec.Start < 0 || rec.Length < 0 || rec.Start+rec.Length > len(tape) {
			continue
		}
		c, err := eng.SegmentContribution(tape[rec.Start:rec.Start+rec.Length], ref.AtOffset, len(tape))
		if err != nil {
			continue
		}
		root = field.Add(root, c)
	}
	r.DeclaredRoot = engine.FormatValue(root)
	tapeRoot, _ := eng.Digest(tape)
	r.DeclaredTapeRoot = engine.FormatValue(tapeRoot)
}
