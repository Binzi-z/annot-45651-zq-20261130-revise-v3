# 可拼接封存带的顺序完整性校验

多个离线采集器把合成封存带的摘要切成有顺序的长度区间。本仓库用 Windows Go
实现并验证一份合并报告：分段校验值按已声明的范围和次序合并、可逆去除已撤回
段的影响，并由两个互相独立的验证器交叉核对。

## 校验模型

域取梅森素数域 GF(P)，P = 2^61 − 1（`internal/field`，梅森折叠归约，无除法、
无 64 位溢出，乘法用 `math/bits` 取 128 位乘积）。对长度 n 的符号带：

```
digest(t) = Σ code(t[i]) · B^(n−1−i)          B = 1000003
```

- **位置化**：权重只取决于符号的绝对位置。等长段互换后各段权重不同，根值必然
  改变——只比较无序校验值集合发现不了交换（见 `verifier demo` 第 2 例）。
- **可合并**：段贡献是域元素，合并即域加法，结合律保证任意分组结果一致；
  保留段被拆成多份正式记录时，合并值仍等于整带直算值。
- **撤回可逆**：撤回 = 域减法 `Remove(root, c)`，恢复 = `Restore(...)` 加回，
  `Add(Sub(a,b),b) == a` 有单元测试和穷举双重保证。
- **只认声明符号**：符号表外的符号直接报 `E_UNKNOWN_SYMBOL`，不参与取值。
- **长度只信正式记录**：`Reference.claimedLength` 与 `Record.length` 不符即
  `E_LENGTH_MISMATCH`，自报值从不参与位置计算。

### 重复计数 vs 合法复用

同一摘要可以出现在不同区间。清单中一条记录第一次出现是主引用（必须落在正式
区间、按次序铺砌）；之后再次引用时：

- 显式标 `reuse`、落点不同且该落点字节与正式记录逐字节相同 → **合法复用**，
  该位置的贡献计入清单根值，计数进 `legalReuseCount`；
- 不标 `reuse` 再计数、或在自己的正式偏移上标 `reuse` → **重复计数**
  `E_DUPLICATE_COUNT`；
- 首次出现就标复用 → `E_REUSE_FIRST_OCCURRENCE`；落点字节不同 →
  `E_REUSE_BYTES_DIFFER`。

## 包结构

| 包 | 职责 |
|---|---|
| `internal/field` | GF(2^61−1) 加/减/乘/归约，含 math/big 参考实现交叉测试 |
| `internal/engine` | 符号编码、权重表、段摘要、段贡献、合并/撤回/恢复、前缀和 |
| `internal/report` | 报告结构、问题码、**验证器 A**、判定证书 |
| `internal/independent` | **独立验证器 B**：不调用 A，自行重放全部核对逻辑，逐字段比对 |
| `internal/builder` | 由正式记录诚实构造报告、根值重算 |
| `internal/exhaustive` | 短符号带穷举切分与篡改族，强制 A/B 结论一致 |
| `internal/bigfixture` | 百万级带与“改一段 → 实际重查分段数”量化 |
| `cmd/verifier` | 命令行入口 |

## 命令行（Windows）

```powershell
go build -o bin\verifier.exe .\cmd\verifier
.\bin\verifier.exe demo        # 诚实合并/等长段交换/中间撤回/复用/重复计数/长度篡改
.\bin\verifier.exe sample out.json
.\bin\verifier.exe verify out.json   # A、B 双路输出判定证书，拒绝时退出码 1
.\bin\verifier.exe exhaustive  # 穷举：63 条带 × 682 种切分，14118 例 A/B 全一致
.\bin\verifier.exe big -n 1000000 -s 1000
```

大夹具实测（本机）：百万符号、1000 段，全量双路验证约 0.3 s；修改任意一段后
**实际重查分段数恒为 1**（全量策略需重查 1000 段），增量根值与随后全量复算
逐位一致。段内校验值只依赖本段字节，根值更新只需两次域运算，与总段数无关。

## 测试

```powershell
go test ./... -count=1
```

覆盖内容：

- 域运算边界（P 归约、模绕回减法可逆、费马小定理、big.Int 交叉乘法）；
- 短符号带（n ≤ 5，字母表 {A,B}）全部 2^n 条带 × 全部切点子集 × 撤回子集；
- 题面点名场景：前缀同摘要、空段（首/中/尾）、等长段交换、中间撤回；
- 篡改族：未知符号、校验值/根值谎报、长度谎报、幽灵引用、撤回后引用、
  全部复用违规——每个变体都断言具体问题码且 A/B 问题码多重集相同；
- 大夹具首/中/末段修改与连续多次修改的增量一致性。
