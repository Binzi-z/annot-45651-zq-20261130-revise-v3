package engine

import (
	"testing"

	"example.com/defensive/task45651/internal/field"
)

// 手工小例子：字母表 {A,B}，A=1，B=2，带 "ABA"（n=3）。
// digest = 1*B^2 + 2*B + 1。
func TestDigestHandComputed(t *testing.T) {
	e := New([]byte("AB"), 8)
	tape := []byte("ABA")
	got, err := e.Digest(tape)
	if err != nil {
		t.Fatal(err)
	}
	want := field.Add(field.Add(field.Mul(1, e.powers[2]), field.Mul(2, e.powers[1])), 1)
	if got != want {
		t.Fatalf("digest = %d, want %d", got, want)
	}
}

// 拆分合并：任意切分后各段贡献之和必须等于整带直算值（组合关系核心性质）。
func TestSplitAndCombine(t *testing.T) {
	e := New([]byte("AB"), 16)
	tape := []byte("AABBBABA")
	whole, err := e.Digest(tape)
	if err != nil {
		t.Fatal(err)
	}
	for _, cut := range [][]int{
		{0, len(tape)},
		{0, 0, len(tape)},           // 首部空段
		{0, 3, 3, 5, len(tape)},     // 中间空段
		{0, 1, 2, 3, 4, 5, 6, 7, 8}, // 逐符号
	} {
		var parts []uint64
		for i := 0; i+1 < len(cut); i++ {
			c, err := e.SegmentContribution(tape[cut[i]:cut[i+1]], cut[i], len(tape))
			if err != nil {
				t.Fatal(err)
			}
			parts = append(parts, c)
		}
		if got := Combine(parts...); got != whole {
			t.Fatalf("cuts %v combined = %d, want %d", cut, got, whole)
		}
	}
}

// 等长段交换：内容不同的两段互换位置后根值必须变化（不能只比无序集合）。
func TestEqualLengthSwapChangesRoot(t *testing.T) {
	e := New([]byte("AB"), 16)
	tape := []byte("AABB") // 段 [AA][BB]
	original, _ := e.Digest(tape)

	swapped := []byte("BBAA")
	swappedRoot, _ := e.Digest(swapped)
	if swappedRoot == original {
		t.Fatal("equal-length swap did not change the root")
	}
	// 用分段贡献模拟交换：把 BB 的内容放到偏移 0，AA 放到偏移 2。
	c1, _ := e.SegmentContribution([]byte("BB"), 0, 4)
	c2, _ := e.SegmentContribution([]byte("AA"), 2, 4)
	if Combine(c1, c2) != swappedRoot {
		t.Fatal("segment-level swap does not match direct digest")
	}
}

// 撤回可逆：移除中间段后再恢复，必须逐位还原原根值。
func TestRevocationReversible(t *testing.T) {
	e := New([]byte("ABCD"), 32)
	tape := []byte("ABCDABC")
	whole, _ := e.Digest(tape)
	mid, _ := e.SegmentContribution(tape[2:5], 2, len(tape))

	without := Remove(whole, mid)
	restored := Restore(without, mid)
	if restored != whole {
		t.Fatalf("restore = %d, want %d", restored, whole)
	}
	// 只保留首尾两段的合并值必须等于撤回后的根值。
	head, _ := e.SegmentContribution(tape[:2], 0, len(tape))
	tail, _ := e.SegmentContribution(tape[5:], 5, len(tape))
	if Combine(head, tail) != without {
		t.Fatal("revoked root disagrees with combining the retained segments")
	}
}

func TestUnknownSymbolAndRange(t *testing.T) {
	e := New([]byte("AB"), 8)
	if _, err := e.Digest([]byte("AC")); err == nil {
		t.Fatal("undeclared symbol C must be rejected")
	}
	if _, err := e.SegmentContribution([]byte("A"), 7, 4); err == nil {
		t.Fatal("range past tape end must be rejected")
	}
	// 空段贡献为 0，且不触发符号检查。
	c, err := e.SegmentContribution(nil, 2, 4)
	if err != nil || c != 0 {
		t.Fatalf("empty segment contribution = (%d,%v), want (0,nil)", c, err)
	}
}

func TestParseFormatRoundTrip(t *testing.T) {
	for _, v := range []uint64{0, 1, field.P - 1, field.P / 7 * 3} {
		got, err := ParseValue(FormatValue(v))
		if err != nil || got != v {
			t.Fatalf("round trip %d -> %d, err=%v", v, got, err)
		}
	}
	for _, bad := range []string{"", "abc", "-1", "12x"} {
		if _, err := ParseValue(bad); err == nil {
			t.Fatalf("ParseValue(%q) should fail", bad)
		}
	}
}
