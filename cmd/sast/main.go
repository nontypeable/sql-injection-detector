package main

import (
	"encoding/json"
	"flag"
	"log"
	"os"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"

	"github.com/nontypeable/sql-injection-detector/internal/air"
	"github.com/nontypeable/sql-injection-detector/internal/frontend"
	"github.com/nontypeable/sql-injection-detector/internal/taint"
)

func main() {
	printAIR := flag.Bool("air", false, "print AIR as JSON to stdout")
	flag.Parse()

	args := flag.Args()
	if len(args) == 0 {
		log.Fatal("usage: sast [-air] <package>")
	}

	pkgs, err := packages.Load(&packages.Config{Mode: packages.LoadAllSyntax}, args...)
	if err != nil {
		log.Fatalf("load packages: %v", err)
	}
	if errCount := packages.PrintErrors(pkgs); errCount > 0 {
		log.Fatalf("package contains %d errors", errCount)
	}

	prog, ssaPkgs := ssautil.Packages(pkgs, ssa.InstantiateGenerics)
	prog.Build()

	for _, pkg := range ssaPkgs {
		if pkg == nil {
			log.Fatal("ssautil: nil package")
		}
	}

	out := &air.Program{Version: air.Version, Language: frontend.Language, Functions: []*air.Function{}}
	for _, fn := range frontend.Functions(prog, ssaPkgs) {
		out.Functions = append(out.Functions, frontend.Convert(fn))
	}

	for _, fn := range out.Functions {
		for _, f := range taint.Analyze(fn) {
			log.Printf("SQL injection in %s: source %%%d -> sink %%%d", f.Function, f.Source, f.Sink)
		}
	}

	if *printAIR {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			log.Fatalf("encode air: %v", err)
		}
	}
}
