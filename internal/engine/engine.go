// Package engine 实现封存带的位置化多项式校验值。
//
// 对长度为 n 的符号带 t[0..n-1]，在 GF(P) 上定义：
//
//	digest(t) = Σ code(t[i]) * B^(n-1-i)
//
// 权重只依赖“符号在整条带中的绝对位置”，因此：
//   - 合并是纯域加法（结合、交换都成立），但等长段互换后各自乘的权重不同，
//     根值必然改变，不能用无序集合比较；
//   - 撤回是减去该段对根值的贡献，再把同一份贡献加回去即可完全恢复，
//     撤回/恢复在域上严格可逆；
//   - 空段贡献为 0，天然可处理。
package engine

import (
	"errors"
	"fmt"

	"example.com/defensive/task45651/internal/field"
)

// Base 是多项式底数，固定为一个小于 P 的素数。
const Base uint64 = 1_000_003

// Engine 持有符号表与预计算的权重表 B^0..B^maxLen。
// 权重在构造时一次性算好，之后所有校验值计算都不再做幂运算。
type Engine struct {
	codes  map[byte]uint64
	alpha  []byte
	powers []uint64 // powers[i] = Base^i
}

// New 按符号表（仓内正式声明的虚构符号，顺序即编号顺序，编号从 1 开始）
// 构造引擎，预计算到 maxTapeLen 个权重。
func New(alphabet []byte, maxTapeLen int) *Engine {
	codes := make(map[byte]uint64, len(alphabet))
	for i, sym := range alphabet {
		codes[sym] = uint64(i + 1) // 0 保留给“无贡献”，避免符号 A 变成恒零项
	}
	powers := make([]uint64, maxTapeLen+1)
	powers[0] = 1
	for i := 1; i <= maxTapeLen; i++ {
		powers[i] = field.Mul(powers[i-1], Base)
	}
	return &Engine{codes: codes, alpha: append([]byte(nil), alphabet...), powers: powers}
}

// Alphabet 返回符号表副本。
func (e *Engine) Alphabet() []byte { return append([]byte(nil), e.alpha...) }

// Code 返回符号在域中的取值；未声明符号返回错误（完整性算法只对声明符号取值）。
func (e *Engine) Code(sym byte) (uint64, error) {
	v, ok := e.codes[sym]
	if !ok {
		return 0, fmt.Errorf("symbol %q is not declared in the codex", string(sym))
	}
	return v, nil
}

// weight 返回绝对位置 offset 上的权重 B^(n-1-offset)。
func (e *Engine) weight(tapeLen, offset int) uint64 {
	return e.powers[tapeLen-1-offset]
}

// Digest 直接计算整段符号带的校验值（独立验证器使用的路径：不信任任何分段）。
func (e *Engine) Digest(tape []byte) (uint64, error) {
	var sum uint64
	for i, sym := range tape {
		code, err := e.Code(sym)
		if err != nil {
			return 0, err
		}
		sum = field.Add(sum, field.Mul(code, e.weight(len(tape), i)))
	}
	return sum, nil
}

// SegmentDigest 计算一个分段自身（以段首为位置 0）的校验值，
// 用于与正式记录里登记的分段校验值核对。
func (e *Engine) SegmentDigest(seg []byte) (uint64, error) {
	return e.Digest(seg)
}

// SegmentContribution 计算分段对“整带根值”的贡献：
//
//	Σ code(seg[j]) * B^(n-1-(offset+j))
//
// 即把段内多项式平移到它在整带中的声明位置。空段贡献为 0。
func (e *Engine) SegmentContribution(seg []byte, offset, tapeLen int) (uint64, error) {
	if offset < 0 || tapeLen < 0 || offset+len(seg) > tapeLen {
		return 0, fmt.Errorf("range [%d,%d) exceeds tape length %d", offset, offset+len(seg), tapeLen)
	}
	var sum uint64
	for j, sym := range seg {
		code, err := e.Code(sym)
		if err != nil {
			return 0, err
		}
		sum = field.Add(sum, field.Mul(code, e.weight(tapeLen, offset+j)))
	}
	return sum, nil
}

// PrefixSums 返回整带绝对权重下的前缀贡献累积和：
//
//	out[end] = Σ_{i<end} code(tape[i]) * B^(n-1-i),  out[0] = 0
//
// 一次 O(n) 扫描；区间 [start,end) 的贡献可由 out[end]-out[start] O(1) 得到，
// 供前缀恒等式核对避免 O(n^2) 重算。
func (e *Engine) PrefixSums(tape []byte) ([]uint64, error) {
	n := len(tape)
	out := make([]uint64, n+1)
	var sum uint64
	for i, sym := range tape {
		code, err := e.Code(sym)
		if err != nil {
			return nil, err
		}
		sum = field.Add(sum, field.Mul(code, e.powers[n-1-i]))
		out[i+1] = sum
	}
	return out, nil
}

// Combine 按已声明的次序把若干分段贡献合并为根值（域加法，结合律保证可任意分组）。
func Combine(contributions ...uint64) uint64 {
	var root uint64
	for _, c := range contributions {
		root = field.Add(root, c)
	}
	return root
}

// Remove 从根值中可逆地移除一份贡献（撤回段）。
// 再次 Remove 同一贡献的逆运算即 Restore：field.Add(root, c)。
func Remove(root, contribution uint64) uint64 {
	return field.Sub(root, contribution)
}

// Restore 把撤回的贡献加回去，与 Remove 互为逆运算。
func Restore(root, contribution uint64) uint64 {
	return field.Add(root, contribution)
}

// ParseValue 解析十进制无符号整数形式的域元素（报告 JSON 中以字符串存储，
// 避免 64 位大整数在不同语言间的浮点化问题）。
func ParseValue(s string) (uint64, error) {
	if s == "" {
		return 0, errors.New("empty field element")
	}
	var v uint64
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch < '0' || ch > '9' {
			return 0, fmt.Errorf("invalid digit %q in %q", string(ch), s)
		}
		digit := uint64(ch - '0')
		if v > (^uint64(0)-digit)/10 {
			return 0, fmt.Errorf("field element %q overflows uint64", s)
		}
		v = v*10 + digit
	}
	if v >= field.P {
		return 0, fmt.Errorf("field element %d is not below P=%d", v, field.P)
	}
	return v, nil
}

// FormatValue 把域元素格式化为十进制字符串。
func FormatValue(v uint64) string {
	return fmt.Sprintf("%d", v)
}
