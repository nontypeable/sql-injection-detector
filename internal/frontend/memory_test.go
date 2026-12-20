package frontend

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"reflect"
	"testing"

	"github.com/nontypeable/sql-injection-detector/internal/air"
	"golang.org/x/tools/go/ssa/ssautil"
)

func convertSource(t *testing.T, source string) *air.Function {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "example.go", "package example\n"+source, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg, _, err := ssautil.BuildPackage(&types.Config{}, fset, types.NewPackage("example.com/example", "example"), []*ast.File{file}, 0)
	if err != nil {
		t.Fatal(err)
	}
	return Convert(pkg.Func("f"))
}

func requireInstr(t *testing.T, fn *air.Function, op string, index int) *air.Instr {
	t.Helper()
	for _, b := range fn.Blocks {
		for _, i := range b.Instrs {
			if string(i.Op) == op && i.Index == index {
				return i
			}
		}
	}
	t.Fatalf("missing %s (index %d): %+v", op, index, fn.Blocks)
	return nil
}

func TestMemoryTranslation(t *testing.T) {
	for _, tc := range []struct{ name, source, allocType string }{
		{"pointer", `func f(v string) *string { p := new(string); *p = v; return p }`, "string"},
		{"struct", `type S struct { A, B string }; func f(v string) *S { return &S{B:v} }`, "example.com/example.S"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fn := convertSource(t, tc.source)
			alloc := requireInstr(t, fn, "alloc", 0)
			if alloc.Const != tc.allocType {
				t.Fatalf("allocated type = %q", alloc.Const)
			}
			address := alloc.ID
			if tc.name == "struct" {
				field := requireInstr(t, fn, "field_addr", 1)
				if !reflect.DeepEqual(field.Args, []air.ValueID{alloc.ID}) {
					t.Fatalf("field base = %v", field.Args)
				}
				address = field.ID
			}
			store := requireInstr(t, fn, "store", 0)
			if store.ID != air.NoValue || !reflect.DeepEqual(store.Args, []air.ValueID{address, fn.Params[0]}) {
				t.Fatalf("store = %+v", store)
			}
			ret := requireInstr(t, fn, "return", 0)
			if !reflect.DeepEqual(ret.Args, []air.ValueID{alloc.ID}) {
				t.Fatalf("return = %v", ret.Args)
			}
		})
	}
}

func TestLoadAndFieldTranslation(t *testing.T) {
	for _, index := range []int{0, 1} {
		name := []string{"A", "B"}[index]
		fn := convertSource(t, `type S struct { A, B string }; func f(s *S) string { return s.`+name+` }`)
		addr := requireInstr(t, fn, "field_addr", index)
		load := requireInstr(t, fn, "load", 0)
		if !reflect.DeepEqual(addr.Args, fn.Params) || !reflect.DeepEqual(load.Args, []air.ValueID{addr.ID}) {
			t.Fatalf("broken address/load chain")
		}
		data, err := json.Marshal(fn)
		if err != nil {
			t.Fatal(err)
		}
		var decoded air.Function
		if err := json.Unmarshal(data, &decoded); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(fn, &decoded) {
			t.Fatal("JSON round trip lost metadata")
		}

		// Результат вызова не адресуем: SSA обязан читать поле значения,
		// тогда как параметр может понижаться через адрес и load.
		value := convertSource(t, `type S struct { A, B string }; func identity(s S) S { return s }; func f(s S) string { return identity(s).`+name+` }`)
		field := requireInstr(t, value, "field", index)
		call := requireInstr(t, value, "call", 0)
		if !reflect.DeepEqual(field.Args, []air.ValueID{call.ID}) {
			t.Fatalf("field base = %v", field.Args)
		}
	}
}

func TestNestedFieldAddresses(t *testing.T) {
	fn := convertSource(t, `type Inner struct { A string }; type Outer struct { N int; I Inner }; func f(s *Outer, v string) string { s.I.A = v; return s.I.A }`)
	outer := requireInstr(t, fn, "field_addr", 1)
	inner := requireInstr(t, fn, "field_addr", 0)
	if !reflect.DeepEqual(outer.Args, fn.Params[:1]) || !reflect.DeepEqual(inner.Args, []air.ValueID{outer.ID}) {
		t.Fatal("nested addresses disconnected")
	}
	store := requireInstr(t, fn, "store", 0)
	if !reflect.DeepEqual(store.Args, []air.ValueID{inner.ID, fn.Params[1]}) {
		t.Fatalf("store = %+v", store)
	}
}

func TestOtherUnaryOperationRemainsUnknown(t *testing.T) {
	fn := convertSource(t, `func f(v bool) bool { return !v }`)
	i := requireInstr(t, fn, "unknown", 0)
	if i.Const != "go:*ssa.UnOp" || !reflect.DeepEqual(i.Args, fn.Params) {
		t.Fatalf("unary fallback = %+v", i)
	}
}
