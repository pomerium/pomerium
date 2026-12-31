package spectest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"slices"
	"strings"
)

// A Document is a specification and its requirements in order.
type Document struct {
	Title        string
	File         string // with its text, in the directory of its package
	Requirements []Requirement
}

// A Reference is to sections of a document and their numbered subsections, or to all
// of the document if there are none. A section without a number is given by its anchor.
type Reference struct {
	Document Document
	Sections []string
}

// Requirements returns the requirements that r refers to.
func (r Reference) Requirements() []Requirement {
	var requirements []Requirement
	for _, q := range r.Document.Requirements {
		in := strings.TrimPrefix(q.Anchor(), "section-") + "."
		if len(r.Sections) == 0 || slices.ContainsFunc(r.Sections, func(section string) bool {
			return strings.HasPrefix(in, section+".")
		}) {
			requirements = append(requirements, q)
		}
	}
	return requirements
}

// A Declaration is where a requirement is declared, and what it says.
type Declaration struct {
	File string
	Line int
	Text string
}

// Declared returns the declarations of the requirements in root, by the name of
// the requirement.
func Declared(root fs.FS) (map[string]Declaration, error) {
	declared := make(map[string]Declaration)
	err := parseFiles(root, "/requirements.go", func(name string, files *token.FileSet, file *ast.File) error {
		ast.Inspect(file, func(n ast.Node) bool {
			if c, ok := n.(*ast.ValueSpec); ok && c.Doc != nil {
				text := strings.ReplaceAll(c.Doc.Text(), "\n  - ", "\n• ")
				_, text, _ = strings.Cut(strings.Join(strings.Fields(text), " "), ": ")
				declared[file.Name.Name+"."+c.Names[0].Name] = Declaration{
					File: name, Line: files.Position(c.Names[0].Pos()).Line, Text: text,
				}
			}
			return true
		})
		return nil
	})
	return declared, err
}

// parseFiles calls visit with each Go file in root whose name ends with suffix.
func parseFiles(root fs.FS, suffix string, visit func(name string, files *token.FileSet, file *ast.File) error) error {
	return fs.WalkDir(root, ".", func(name string, _ fs.DirEntry, err error) error {
		if err != nil || !strings.HasSuffix(name, suffix) {
			return err
		}
		source, err := fs.ReadFile(root, name)
		if err != nil {
			return err
		}
		files := token.NewFileSet()
		file, err := parser.ParseFile(files, name, source, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		return visit(name, files, file)
	})
}
