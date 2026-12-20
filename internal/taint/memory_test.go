package taint

import (
	"github.com/nontypeable/sql-injection-detector/internal/air"
	"testing"
)

// Новые операции должны сохранять прежнее приближение по операндам.
// Этот тест не утверждает поддержку записей и чтений общей памяти.
func TestMemoryOperandPropagation(t *testing.T) {
	for _, op := range []air.Op{"load", "field", "field_addr"} {
		t.Run(string(op), func(t *testing.T) {
			fn := &air.Function{Blocks: []*air.Block{{Instrs: []*air.Instr{
				{ID: 0, Op: air.OpCall, Callee: "(*net/http.Request).FormValue"},
				{ID: 1, Op: op, Args: []air.ValueID{0}},
				{ID: 2, Op: air.OpCall, Callee: "(*database/sql.DB).Query", Args: []air.ValueID{3, 1}},
			}}}}
			findings := Analyze(fn)
			if len(findings) != 1 || findings[0].Source != 0 || findings[0].Sink != 2 {
				t.Fatalf("findings = %v", findings)
			}
		})
	}
}
