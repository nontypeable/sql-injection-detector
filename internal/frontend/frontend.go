// Package frontend переводит Go-код (SSA из golang.org/x/tools/go/ssa) в AIR.
package frontend

import (
	"slices"
	"strings"

	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// Language — значение поля language в AIR, который строит этот фронтенд.
const Language = "go"

// Functions возвращает все функции пользовательского кода из пакетов pkgs:
// функции уровня пакета, методы и замыкания, в стабильном порядке.
// Синтетические функции (инициализаторы пакетов, обёртки) и функции без тела пропускаются.
func Functions(prog *ssa.Program, pkgs []*ssa.Package) []*ssa.Function {
	initial := make(map[*ssa.Package]bool, len(pkgs))
	for _, p := range pkgs {
		initial[p] = true
	}

	var fns []*ssa.Function
	for fn := range ssautil.AllFunctions(prog) {
		if fn.Synthetic != "" || len(fn.Blocks) == 0 || !initial[fn.Package()] {
			continue
		}
		fns = append(fns, fn)
	}

	slices.SortFunc(fns, func(a, b *ssa.Function) int {
		return strings.Compare(a.String(), b.String())
	})

	return fns
}
