// Package field 实现素域 GF(p)，p = 2^61 - 1（梅森素数）。
//
// 选这个域的原因：
//   - 加法/乘法都在整数环中可结合、可交换，合并与撤回只需域运算，与次序解耦的
//     同时仍由权重表保留绝对位置信息；
//   - 减法恒可逆（Add(Sub(a,b),b)==a），这是“可逆去除撤回段影响”的数学基础；
//   - 模 p 归约利用 p=2^61-1 的梅森性质，只需要移位和加法，无需除法。
package field

import (
	"math/bits"
)

// P = 2^61 - 1。
const P uint64 = (uint64(1) << 61) - 1

// Reduce 把任意 uint64 归约到 [0, P]。
//
// 由 2^61 ≡ 1 (mod P)：x = hi*2^61 + lo ≡ hi + lo (mod P)，
// hi 最多 7 位，相加后至多再归约一次。
func Reduce(x uint64) uint64 {
	y := (x >> 61) + (x & P)
	if y >= P {
		y -= P
	}
	return y
}

// Add 返回 a+b mod P，入参与出参都在 [0, P]。
func Add(a, b uint64) uint64 {
	return Reduce(a + b)
}

// Sub 返回 a-b mod P（模意义下的减法，永不下溢）。
func Sub(a, b uint64) uint64 {
	if a >= b {
		return a - b
	}
	// a < b 时 a-b ≡ a-b+P = P-(b-a) (mod P)
	return P - (b - a)
}

// Mul 返回 a*b mod P。先用 math/bits 取 128 位乘积的高低位，
// 再按梅森性质把 128 位值 x = hi*2^64 + lo 归约：
//
//	2^64 = 2^3 * 2^61 ≡ 2^3 = 8 (mod P)
//	x ≡ hi*8 + lo (mod P)
//
// hi*8 最大约 2^67，交给 Reduce 再走一次 2^61 折叠即可。
func Mul(a, b uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	reduced := Reduce(lo) + hi*8
	return Reduce(reduced)
}

// Pow 返回 base^exp mod P，仅用于测试与工具场景。
func Pow(base uint64, exp uint64) uint64 {
	result := uint64(1)
	for exp > 0 {
		if exp&1 == 1 {
			result = Mul(result, base)
		}
		base = Mul(base, base)
		exp >>= 1
	}
	return result
}
