// Command air2maude читает AIR JSON со stdin и печатает Maude-модуль PROBE
// с ground-термом program и двумя reduce: taint без нормализации и с ней.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/nontypeable/sql-injection-detector/internal/air"
)

func main() {
	fnFilter := flag.String("function", "", "substring of function name to analyze (default: first function)")
	flag.Parse()

	var prog air.Program
	if err := json.NewDecoder(os.Stdin).Decode(&prog); err != nil {
		log.Fatalf("decode AIR: %v", err)
	}

	var fn *air.Function
	for _, f := range prog.Functions {
		if *fnFilter == "" || strings.Contains(f.Name, *fnFilter) {
			fn = f
			break
		}
	}
	if fn == nil {
		log.Fatalf("function %q not found in AIR", *fnFilter)
	}

	var instrs []string
	for _, b := range fn.Blocks {
		for _, in := range b.Instrs {
			if s, ok := convertInstr(in); ok {
				instrs = append(instrs, s)
			}
		}
	}

	fmt.Printf("--- function: %s\n", fn.Name)
	fmt.Printf("mod PROBE is\n  protecting AIR-TAINT .\n  op program : -> Instrs .\n  eq program =\n    %s .\nendm\n\n",
		instrsTerm(instrs))
	fmt.Println("--- taint без нормализации:")
	fmt.Println("reduce taintFindings(program, taintRun(program, noTaint), noFindings) .")
	fmt.Println("--- taint с нормализацией:")
	fmt.Println("reduce taintFindings(normalize(program), taintRun(normalize(program), noTaint), noFindings) .")
	fmt.Println("--- нормализованный AIR:")
	fmt.Println("reduce normalize(program) .")
}

func convertInstr(in *air.Instr) (string, bool) {
	switch in.Op {
	case air.OpCall:
		if in.ID < 0 {
			return "", false
		}
		return fmt.Sprintf("iCall(%d, %s, %s)", in.ID, quote(in.Callee), argsTerm(in.Args)), true
	case air.OpConcat:
		if in.ID < 0 {
			return "", false
		}
		return fmt.Sprintf("iConcat(%d, %s)", in.ID, argsTerm(in.Args)), true
	case air.OpAlloc:
		if in.ID < 0 {
			return "", false
		}
		return fmt.Sprintf("iAlloc(%d, %s)", in.ID, quote(in.Const)), true
	case air.OpFieldAddr:
		if in.ID < 0 {
			return "", false
		}
		var base air.ValueID
		if len(in.Args) > 0 {
			base = in.Args[0]
		}
		return fmt.Sprintf("iFaddr(%d, %d, %d)", in.ID, base, in.Index), true
	case air.OpLoad:
		if in.ID < 0 || len(in.Args) == 0 {
			return "", false
		}
		return fmt.Sprintf("iLoad(%d, %d)", in.ID, in.Args[0]), true
	case air.OpStore:
		if len(in.Args) < 2 {
			return "", false
		}
		return fmt.Sprintf("iStore(%d, %d)", in.Args[0], in.Args[1]), true
	case air.OpConst, air.OpRef, air.OpBinOp:
		if in.ID < 0 {
			return "", false
		}
		return fmt.Sprintf("iPure(%d)", in.ID), true
	default:
		// extract, phi, field, unknown и остальные значения-инструкции:
		// taint переносится по операндам.
		if in.ID < 0 {
			return "", false
		}
		return fmt.Sprintf("iProp(%d, %s)", in.ID, argsTerm(in.Args)), true
	}
}

func argsTerm(args []air.ValueID) string {
	res := "noVals"
	for i := len(args) - 1; i >= 0; i-- {
		if args[i] < 0 {
			continue
		}
		res = fmt.Sprintf("vc(%d, %s)", args[i], res)
	}
	return res
}

func instrsTerm(instrs []string) string {
	res := "noInstrs"
	for i := len(instrs) - 1; i >= 0; i-- {
		res = fmt.Sprintf("iIns(%s, %s)", instrs[i], res)
	}
	return res
}

func quote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}
