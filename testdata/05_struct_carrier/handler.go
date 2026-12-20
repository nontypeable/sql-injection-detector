package structcarrier

import (
	"database/sql"
	"net/http"
)

// Query — структура-передатчик: значение из запроса кладётся в поле SQL.
type Query struct {
	SQL string
}

// Handler уязвим: id кладётся в структуру, читается из неё и склеивается в запрос.
func Handler(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	id := r.FormValue("id")

	q := &Query{SQL: id}
	query := "SELECT * FROM users WHERE id = " + q.SQL

	rows, err := db.Query(query)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()
}
