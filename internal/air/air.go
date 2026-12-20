package air

const Version = 2

type ValueID int

type Op string

const (
	OpCall      Op = "call"
	OpConcat    Op = "concat"
	OpBinOp     Op = "binop"
	OpConst     Op = "const"
	OpRef       Op = "ref" // ссылка на функцию, глобальную переменную и т.п.
	OpExtract   Op = "extract"
	OpPhi       Op = "phi"
	OpBranch    Op = "branch"
	OpJump      Op = "jump"
	OpReturn    Op = "return"
	OpAlloc     Op = "alloc"      // адрес нового объекта, const — тип объекта
	OpLoad      Op = "load"       // чтение по адресу args[0]
	OpStore     Op = "store"      // запись args[1] по адресу args[0], без результата
	OpField     Op = "field"      // значение поля index структуры args[0]
	OpFieldAddr Op = "field_addr" // адрес поля index структуры по адресу args[0]
	OpUnknown   Op = "unknown"    // инструкция SSA, которую AIR пока не понимает
)

// NoValue — ID инструкции, которая не определяет значения (jump, return, store).
const NoValue ValueID = -1

type Program struct {
	Version   int         `json:"version"`
	Language  string      `json:"language"`
	Functions []*Function `json:"functions"`
}

type Function struct {
	Name   string    `json:"name"`
	Pos    *Pos      `json:"pos,omitempty"`
	Params []ValueID `json:"params"`
	Blocks []*Block  `json:"blocks"`
}

type Block struct {
	Index  int      `json:"index"`
	Instrs []*Instr `json:"instrs"`
	Succs  []int    `json:"succs"` // индексы блоков, куда можно перейти из этого
	Preds  []int    `json:"preds"` // индексы блоков, откуда можно прийти; порядок задаёт порядок args у phi
}

type Instr struct {
	ID     ValueID   `json:"id"` // значение, которое определяет инструкция
	Op     Op        `json:"op"`
	Pos    *Pos      `json:"pos,omitempty"`    // позиция в исходном коде; у служебных const/ref её нет
	Callee string    `json:"callee,omitempty"` // для вызова: имя функции
	Args   []ValueID `json:"args,omitempty"`   // на какие значения ссылается инструкция
	Const  string    `json:"const,omitempty"`  // для константы: её значение; для прочих — уточнение вида
	Index  int       `json:"index,omitempty"`  // для extract/field/field_addr: номер элемента или поля (с 0)
}

type Pos struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Col  int    `json:"col"`
}
