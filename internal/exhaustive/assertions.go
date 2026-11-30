package exhaustive

import (
	"slices"

	"example.com/defensive/task45651/internal/independent"
	"example.com/defensive/task45651/internal/report"
)

// mustAgree 同时跑验证器 A、B，逐字段比对；wantAccepted 给出期望判定。
func mustAgree(r *report.Report, wantAccepted bool, fail func(string, ...any), st *Stats) *report.Verdict {
	va := report.Verify(r)
	vb := independent.Verify(r)
	if diffs := independent.Compare(va, vb); len(diffs) != 0 {
		fail("A/B disagreement on %q: %v", r.Title, diffs)
	}
	if va.Accepted != wantAccepted {
		fail("case %q accepted=%v, want %v; findings=%v", r.Title, va.Accepted, wantAccepted, va.Findings)
	}
	if va.Accepted {
		st.Accepted++
	} else {
		st.Rejected++
	}
	return va
}

// mustReject 断言报告必须被拒（且 A/B 一致）。
func mustReject(r *report.Report, fail func(string, ...any), st *Stats) {
	mustAgree(r, false, fail, st)
}

// mustRejectWith 断言拒绝原因中必须包含指定问题码，且 A/B 问题码多重集一致。
func mustRejectWith(r *report.Report, code string, fail func(string, ...any), st *Stats) {
	va := report.Verify(r)
	vb := independent.Verify(r)
	if diffs := independent.Compare(va, vb); len(diffs) != 0 {
		fail("A/B disagreement on %q: %v", r.Title, diffs)
	}
	codes := make([]string, 0, len(va.Findings))
	for _, f := range va.Findings {
		codes = append(codes, f.Code)
	}
	if !slices.Contains(codes, code) {
		fail("case %q missing expected code %s; got %v", r.Title, code, codes)
	}
	if va.Accepted {
		fail("case %q unexpectedly accepted", r.Title)
	}
	st.Rejected++
}

// assertPrefixAndRoots 核对诚实报告的前缀标志与三值一致性。
func assertPrefixAndRoots(r *report.Report, fail func(string, ...any)) {
	v := report.Verify(r)
	if !v.PrefixOK || !v.ReversibilityOK {
		fail("honest report %q prefix=%v reversibility=%v", r.Title, v.PrefixOK, v.ReversibilityOK)
	}
	if v.TapeRoot != r.DeclaredTapeRoot || v.ManifestRoot != r.DeclaredRoot {
		fail("honest report %q roots not reproduced", r.Title)
	}
}

// assertRevocation 核对撤回的可逆性：撤回后 retained 根值等于“去除撤回影响”，
// 且撤回数被正确统计。
func assertRevocation(r *report.Report, fail func(string, ...any)) {
	v := report.Verify(r)
	withdrawn := 0
	for _, rec := range r.Records {
		if rec.Withdrawn {
			withdrawn++
		}
	}
	if v.Stats.WithdrawnCount != withdrawn {
		fail("withdrawn count = %d, want %d", v.Stats.WithdrawnCount, withdrawn)
	}
	if !v.ReversibilityOK {
		fail("revocation case %q not reversible: %v", r.Title, v.Findings)
	}
}
