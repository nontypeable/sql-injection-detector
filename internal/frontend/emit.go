package frontend

import (
	"fmt"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/ssa"

	"github.com/nontypeable/sql-injection-detector/internal/air"
)

// dynamicCallee — значение callee, когда вызываемую функцию нельзя назвать по имени.
const dynamicCallee = "<dynamic>"

// emit переводит одну SSA-инструкцию и добавляет её в текущий блок.
func (c *converter) emit(src ssa.Instruction) {
	dst := &air.Instr{ID: air.NoValue, Pos: c.position(src.Pos())}
	if v, ok := src.(ssa.Value); ok {
		dst.ID = c.ids[v]
	}

	// Операнды вычисляем до добавления dst в блок: константы-операнды
	// должны оказаться в блоке раньше инструкции, которая их использует.
	switch s := src.(type) {
	case *ssa.Alloc:
		dst.Op = air.OpAlloc
		dst.Const = types.TypeString(s.Type().Underlying().(*types.Pointer).Elem(), nil)
	case *ssa.Store:
		dst.Op = air.OpStore
		dst.Args = c.operands([]ssa.Value{s.Addr, s.Val})
	case *ssa.UnOp:
		if s.Op == token.MUL {
			dst.Op = air.OpLoad
			dst.Args = c.operands([]ssa.Value{s.X})
		} else {
			dst.Op = air.OpUnknown
			dst.Const = Language + ":" + fmt.Sprintf("%T", s)
			dst.Args = c.operands(valueOperands(src))
		}
	case *ssa.Field:
		dst.Op = air.OpField
		dst.Index = s.Field
		dst.Args = c.operands([]ssa.Value{s.X})
	case *ssa.FieldAddr:
		dst.Op = air.OpFieldAddr
		dst.Index = s.Field
		dst.Args = c.operands([]ssa.Value{s.X})
	case *ssa.Call:
		var args []ssa.Value
		dst.Op = air.OpCall
		dst.Callee, args = callTarget(s.Common())
		dst.Args = c.operands(args)
	case *ssa.BinOp:
		dst.Op, dst.Const = binOpKind(s)
		dst.Args = c.operands([]ssa.Value{s.X, s.Y})
	case *ssa.Extract:
		dst.Op = air.OpExtract
		dst.Index = s.Index
		dst.Args = c.operands([]ssa.Value{s.Tuple})
	case *ssa.Phi:
		dst.Op = air.OpPhi
		dst.Args = c.operands(s.Edges)
	case *ssa.If:
		dst.Op = air.OpBranch
		dst.Args = c.operands([]ssa.Value{s.Cond})
	case *ssa.Jump:
		dst.Op = air.OpJump
	case *ssa.Return:
		dst.Op = air.OpReturn
		dst.Args = c.operands(s.Results)
	default:
		dst.Op = air.OpUnknown
		dst.Const = Language + ":" + fmt.Sprintf("%T", s)
		dst.Args = c.operands(valueOperands(src))
	}

	c.block.Instrs = append(c.block.Instrs, dst)
}

// callTarget возвращает имя вызываемой функции и полный список аргументов,
// где получатель метода (или вызываемое значение) стоит первым.
func callTarget(call *ssa.CallCommon) (callee string, args []ssa.Value) {
	switch {
	case call.IsInvoke():
		return call.Method.FullName(), prepend(call.Value, call.Args)
	case call.StaticCallee() != nil:
		return call.StaticCallee().String(), call.Args
	default:
		return dynamicCallee, prepend(call.Value, call.Args)
	}
}

func prepend(first ssa.Value, rest []ssa.Value) []ssa.Value {
	return append([]ssa.Value{first}, rest...)
}

// binOpKind определяет операцию AIR для бинарной операции и её уточнение (оператор).
// Сложение строк — это concat, остальное — binop с оператором в const.
func binOpKind(b *ssa.BinOp) (op air.Op, detail string) {
	if b.Op == token.ADD && isString(b.Type()) {
		return air.OpConcat, ""
	}
	return air.OpBinOp, b.Op.String()
}

func isString(t types.Type) bool {
	basic, ok := t.Underlying().(*types.Basic)
	return ok && basic.Info()&types.IsString != 0
}

// valueOperands возвращает все значения-операнды инструкции.
func valueOperands(instr ssa.Instruction) []ssa.Value {
	var vals []ssa.Value
	for _, p := range instr.Operands(nil) {
		if p != nil && *p != nil {
			vals = append(vals, *p)
		}
	}
	return vals
}
