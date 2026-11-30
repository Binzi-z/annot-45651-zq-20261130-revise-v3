// Package report 定义合并报告的数据结构与判定证书。
//
// 信任边界：
//   - Record（正式记录）是唯一可信的长度与分段校验值来源；
//   - Reference 里的 ClaimedLength 只是采集器自报，验证器不得用它标定长度；
//   - Tape 是合成封存带的原始符号，报告里的一切根值都必须能由它独立复算。
package report

// Record 是仓内正式记录：一个有顺序的长度区间及其登记校验值。
type Record struct {
	ID        string `json:"id"`
	Start     int    `json:"start"`
	Length    int    `json:"length"`
	Checksum  string `json:"checksum"` // 段自身校验值（GF(P) 十进制字符串）
	Withdrawn bool   `json:"withdrawn,omitempty"`
}

// Reference 是合并清单中的一次引用。
type Reference struct {
	RecordID      string `json:"recordId"`
	AtOffset      int    `json:"atOffset"`
	Reuse         bool   `json:"reuse,omitempty"`         // 有意重复引用 → 合法复用
	ClaimedLength int    `json:"claimedLength,omitempty"` // 自报长度，仅用于核对，不被信任
}

// Report 是一份待验证的合并报告。
type Report struct {
	Title            string      `json:"title"`
	Alphabet         string      `json:"alphabet"` // 仓内声明的虚构符号表
	Tape             string      `json:"tape"`     // 封存带原文（大夹具可走旁路，不在 JSON 内联）
	TapeLength       int         `json:"tapeLength"`
	Records          []Record    `json:"records"`
	Manifest         []Reference `json:"manifest"`
	DeclaredRoot     string      `json:"declaredRoot"`     // 清单根值（含合法复用的重复贡献）
	DeclaredTapeRoot string      `json:"declaredTapeRoot"` // 全带直算根值（撤回前）
}

// Finding 是验证中发现的一个问题。
type Finding struct {
	Code     string `json:"code"`
	Message  string `json:"message"`
	RefIndex int    `json:"refIndex,omitempty"`
	RecordID string `json:"recordId,omitempty"`
}

// Stats 汇总证书上的计数。
type Stats struct {
	RecordCount       int `json:"recordCount"`
	WithdrawnCount    int `json:"withdrawnCount"`
	EmptySegmentCount int `json:"emptySegmentCount"`
	ReferenceCount    int `json:"referenceCount"`
	LegalReuseCount   int `json:"legalReuseCount"`
	DuplicateCount    int `json:"duplicateCount"`
	RecheckedSegments int `json:"recheckedSegments"`
}

// Verdict 是判定证书。
type Verdict struct {
	Accepted        bool       `json:"accepted"`
	TapeRoot        string     `json:"tapeRoot"`
	ManifestRoot    string     `json:"manifestRoot"`
	RetainedRoot    string     `json:"retainedRoot"` // 撤回影响被去除后的根值
	ReversibilityOK bool       `json:"reversibilityOk"`
	PrefixOK        bool       `json:"prefixOk"`
	SameDigestPairs [][]string `json:"sameDigestPairs"` // 同摘要出现在不同区间的记录对
	Findings        []Finding  `json:"findings"`
	Stats           Stats      `json:"stats"`
}

// 问题码集中声明，独立验证器复用同一套码以便逐条比对。
const (
	CodeUnknownSymbol        = "E_UNKNOWN_SYMBOL"
	CodeUnknownRecord        = "E_UNKNOWN_RECORD"
	CodeLengthMismatch       = "E_LENGTH_MISMATCH"
	CodeWithdrawnReferenced  = "E_WITHDRAWN_REFERENCED"
	CodeDuplicateCount       = "E_DUPLICATE_COUNT"
	CodeReuseFirstOccurrence = "E_REUSE_FIRST_OCCURRENCE"
	CodeReuseBytesDiffer     = "E_REUSE_BYTES_DIFFER"
	CodeRangeOutOfTape       = "E_RANGE_OUT_OF_TAPE"
	CodeOrderGap             = "E_ORDER_GAP"
	CodeOrderOverlap         = "E_ORDER_OVERLAP"
	CodeChecksumMismatch     = "E_CHECKSUM_MISMATCH"
	CodeRootMismatch         = "E_ROOT_MISMATCH"
	CodeTapeRootMismatch     = "E_TAPE_ROOT_MISMATCH"
	CodePartitionBroken      = "E_PARTITION_BROKEN"
	CodeBadFieldElement      = "E_BAD_FIELD_ELEMENT"
)
