package frontend

import (
	"go/constant"
	"go/token"

	"golang.org/x/tools/go/ssa"

	"github.com/nontypeable/sql-injection-detector/internal/air"
)

// Convert переводит одну SSA-функцию в AIR.
func Convert(fn *ssa.Function) *air.Function {
	c := &converter{ids: make(map[ssa.Value]air.ValueID), fset: fn.Prog.Fset}

	out := &air.Function{
		Name:   fn.String(),
		Pos:    c.position(fn.Pos()),
		Params: []air.ValueID{},
	}
	for _, p := range fn.Params {
		out.Params = append(out.Params, c.define(p))
	}

	c.defineAll(fn)

	for _, b := range fn.Blocks {
		if b == fn.Recover {
			continue
		}
		out.Blocks = append(out.Blocks, c.convertBlock(b))
	}

	return out
}

// converter хранит состояние перевода одной функции.
type converter struct {
	ids   map[ssa.Value]air.ValueID // ID, выданные значениям функции
	next  air.ValueID               // следующий свободный ID
	block *air.Block                // блок, в который сейчас пишем
	fset  *token.FileSet
}

// defineAll раздаёт ID всем значениям функции заранее: инструкция может ссылаться
// на значение, которое определено ниже (например, в phi по циклу).
func (c *converter) defineAll(fn *ssa.Function) {
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if v, ok := instr.(ssa.Value); ok {
				c.define(v)
			}
		}
	}
}

func (c *converter) convertBlock(b *ssa.BasicBlock) *air.Block {
	c.block = &air.Block{
		Index: b.Index,
		Succs: blockIndices(b.Succs),
		// Порядок preds совпадает с порядком Edges у phi в go/ssa.
		Preds: blockIndices(b.Preds),
	}
	for _, instr := range b.Instrs {
		c.emit(instr)
	}

	return c.block
}

// blockIndices возвращает номера блоков; для пустого списка — пустой срез, не nil.
func blockIndices(blocks []*ssa.BasicBlock) []int {
	idx := make([]int, 0, len(blocks))
	for _, b := range blocks {
		idx = append(idx, b.Index)
	}
	return idx
}

// define выдаёт значению новый ID (или возвращает уже выданный).
func (c *converter) define(v ssa.Value) air.ValueID {
	if id, ok := c.ids[v]; ok {
		return id
	}
	id := c.fresh()
	c.ids[v] = id

	return id
}

func (c *converter) fresh() air.ValueID {
	id := c.next
	c.next++

	return id
}

// operand возвращает ID значения-операнда. Константы и ссылки на функции
// не имеют своей инструкции в SSA, поэтому для них создаём инструкцию в AIR.
func (c *converter) operand(v ssa.Value) air.ValueID {
	if id, ok := c.ids[v]; ok {
		return id
	}

	instr := &air.Instr{ID: c.fresh()}
	if k, ok := v.(*ssa.Const); ok {
		instr.Op = air.OpConst
		instr.Const = constString(k)
	} else {
		instr.Op = air.OpRef
		instr.Const = v.Name()
	}
	c.block.Instrs = append(c.block.Instrs, instr)

	return instr.ID
}

func (c *converter) operands(vals []ssa.Value) []air.ValueID {
	ids := make([]air.ValueID, 0, len(vals))
	for _, v := range vals {
		ids = append(ids, c.operand(v))
	}

	return ids
}

// constString записывает значение константы строкой: текст для строк, точная запись для остальных.
func constString(k *ssa.Const) string {
	if k.Value == nil {
		return "nil"
	}
	if k.Value.Kind() == constant.String {
		return constant.StringVal(k.Value)
	}

	return k.Value.ExactString()
}
