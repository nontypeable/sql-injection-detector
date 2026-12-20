package frontend

import (
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/nontypeable/sql-injection-detector/internal/air"
)

// position переводит позицию go/token в AIR. Для невалидной позиции возвращает nil.
func (c *converter) position(p token.Pos) *air.Pos {
	if !p.IsValid() {
		return nil
	}
	pos := c.fset.Position(p)

	return &air.Pos{File: relPath(pos.Filename), Line: pos.Line, Col: pos.Column}
}

var workDir = sync.OnceValue(func() string {
	wd, err := os.Getwd()
	if err != nil {
		return ""
	}
	return wd
})

// relPath делает путь относительным к текущей папке, чтобы вывод не зависел от машины.
// Файлы вне текущей папки остаются с абсолютным путём.
func relPath(path string) string {
	wd := workDir()
	if wd == "" {
		return path
	}
	rel, err := filepath.Rel(wd, path)
	if err != nil || strings.HasPrefix(rel, "..") {
		return path
	}
	return filepath.ToSlash(rel)
}
