package field

import "math/big"

// mulBig 用 math/big 做独立参考实现，专门给测试交叉核对快速路径。
func mulBig(a, b uint64) uint64 {
	x := new(big.Int).SetUint64(a)
	y := new(big.Int).SetUint64(b)
	x.Mul(x, y)
	x.Mod(x, new(big.Int).SetUint64(P))
	return x.Uint64()
}
