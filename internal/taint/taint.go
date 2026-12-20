package taint

import "github.com/nontypeable/sql-injection-detector/internal/air"

// sources — функции, возвращающие недоверенные данные (Model Registry, источники).
var sources = map[string]bool{
	"(*net/http.Request).FormValue": true,
}

// sinks — функции-стоки и номер аргумента в Instr.Args, куда нельзя
// пускать tainted-значения.
//
// Внимание: у метода в Args первым идёт получатель (db), поэтому текст запроса
// здесь под номером 1, хотя в README он называется «аргумент 0».
var sinks = map[string]int{
	"(*database/sql.DB).Query":    1,
	"(*database/sql.DB).QueryRow": 1,
	"(*database/sql.DB).Exec":     1,
}

// Finding — найденная уязвимость.
type Finding struct {
	Function string
	Source   air.ValueID // значение, с которого началась порча
	Sink     air.ValueID // вызов-сток, получивший tainted-значение
}

// Analyze проходит по функции один раз по блокам по порядку и возвращает
// найденные уязвимости. Это прототип: циклы и phi-слияния учтены грубо.
func Analyze(fn *air.Function) []Finding {
	origin := make(map[air.ValueID]air.ValueID) // tainted-значение -> его источник

	var findings []Finding

	for _, block := range fn.Blocks {
		for _, instr := range block.Instrs {
			if instr.Op == air.OpCall && sources[instr.Callee] {
				origin[instr.ID] = instr.ID
				continue
			}

			if instr.Op == air.OpCall {
				if idx, ok := sinks[instr.Callee]; ok && idx < len(instr.Args) {
					if src, tainted := origin[instr.Args[idx]]; tainted {
						findings = append(findings, Finding{Function: fn.Name, Source: src, Sink: instr.ID})
					}
				}
			}

			if !propagates(instr) {
				continue
			}
			for _, arg := range instr.Args {
				if src, tainted := origin[arg]; tainted {
					origin[instr.ID] = src
					break
				}
			}
		}
	}

	return findings
}

// propagates сообщает, переносит ли инструкция taint с аргументов на результат.
//
// Выбор консервативный: если не уверены, что taint исчезает, считаем, что переносится.
// Так мы реже пропускаем уязвимость, ценой возможных ложных срабатываний.
func propagates(instr *air.Instr) bool {
	switch instr.Op {
	case air.OpConcat, air.OpExtract, air.OpPhi, air.OpLoad, air.OpField, air.OpFieldAddr:
		// Для памяти пока лишь перенос по операндам; store -> load требует
		// отдельной модели памяти и здесь ещё не поддерживается.
		return true
	case air.OpCall:
		// Результат стока (строки из БД) tainted-запросом не считаем.
		// Остальные вызовы переносят taint: пока нет summaries, мы не знаем,
		// что внутри. Санитайзеры (strconv.Atoi) появятся вместе с моделями.
		_, isSink := sinks[instr.Callee]
		return !isSink
	case air.OpUnknown:
		// Slice, MakeInterface и прочее, чего AIR пока не понимает.
		return true
	case air.OpBinOp:
		// Сравнения дают bool, арифметика даёт число: SQL-синтаксис в них не пронести.
		return false
	case air.OpConst, air.OpRef, air.OpBranch, air.OpJump, air.OpReturn, air.OpAlloc, air.OpStore:
		return false
	}

	return false
}
