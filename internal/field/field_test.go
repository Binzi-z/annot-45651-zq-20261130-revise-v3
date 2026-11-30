package field

import "testing"

func TestArithmeticRoundTrip(t *testing.T) {
	// 梅森素数边界：P 自身归约为 0，2^61 归约为 1。
	if got := Reduce(P); got != 0 {
		t.Fatalf("Reduce(P) = %d, want 0", got)
	}
	if got := Reduce(uint64(1) << 61); got != 1 {
		t.Fatalf("Reduce(2^61) = %d, want 1", got)
	}
	// 减法可逆：Sub 后再 Add 必须还原，覆盖 a<b 的模绕回路径。
	for _, pair := range [][2]uint64{{0, 1}, {123456789, 987654321}, {P - 1, P / 2}, {P / 3, P - 7}} {
		a, b := pair[0], pair[1]
		if got := Add(Sub(a, b), b); got != a {
			t.Fatalf("Add(Sub(%d,%d),%d) = %d", a, b, b, got)
		}
		if got := Sub(Add(a, b), b); got != a {
			t.Fatalf("Sub(Add(%d,%d),%d) = %d", a, b, b, got)
		}
	}
	// 乘法与 math/big 参考实现交叉核对，覆盖接近 P 的大值（128 位折叠路径）。
	for _, pair := range [][2]uint64{{P - 1, P - 1}, {P - 1, P / 3}, {1 << 60, (1 << 59) + 7}, {1_000_003, 1_000_003}} {
		got := Mul(pair[0], pair[1])
		want := mulBig(pair[0], pair[1])
		if got != want {
			t.Fatalf("Mul(%d,%d) = %d, want %d", pair[0], pair[1], got, want)
		}
	}
	// 费马小定理：a^(P-1) == 1（1000003 即 engine.Base，field 包不能反向引用 engine）。
	if got := Pow(1_000_003, P-1); got != 1 {
		t.Fatalf("Fermat check failed: %d", got)
	}
}
