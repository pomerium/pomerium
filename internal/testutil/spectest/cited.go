package spectest

import (
	"fmt"
	"go/ast"
	"go/token"
	"io/fs"
	"path"
	"strconv"
	"strings"
)

// A Citation is a call to Covers, Deviates or RecordDeviation, or an entry in the
// covers field of a table test.
type Citation struct {
	File      string
	Line      int
	Test      string // the function and its subtests, up to one whose name is not a literal
	Deviation string // the reason, or "" for Covers
	Ticket    string // of the deviation, if it has one
}

// Cited returns where the tests in root cite the requirements from the packages
// directly below parent, by the name of the requirement.
func Cited(root fs.FS, parent string) (map[string][]Citation, error) {
	cited := make(map[string][]Citation)
	err := parseFiles(root, "_test.go", func(name string, files *token.FileSet, file *ast.File) (err error) {
		packages := make(map[string]string) // by the name they are imported as
		for _, i := range file.Imports {
			p, _ := literal(i.Path)
			if dir, pkg := path.Split(p); dir != parent+"/" {
				continue
			} else if i.Name != nil {
				packages[i.Name.Name] = pkg
			} else {
				packages[pkg] = pkg
			}
		}
		cite := func(e ast.Expr, stack []ast.Node, ticket, deviation string) {
			x, requirement := selector(e)
			if pkg := packages[x]; pkg != "" {
				requirement = pkg + "." + requirement
				cited[requirement] = append(cited[requirement], Citation{
					File: name, Line: files.Position(e.Pos()).Line, Test: testName(stack), Deviation: deviation, Ticket: ticket,
				})
			}
		}
		ast.PreorderStack(file, nil, func(n ast.Node, stack []ast.Node) bool {
			switch n := n.(type) {
			case *ast.KeyValueExpr:
				list, ok := n.Value.(*ast.CompositeLit)
				if key, isIdent := n.Key.(*ast.Ident); !ok || !isIdent || key.Name != "covers" {
					return true
				}
				for _, e := range list.Elts {
					cite(e, stack, "", "")
				}
			case *ast.CallExpr:
				switch _, f := selector(n.Fun); f {
				case "Covers":
					for _, e := range n.Args[1:] {
						cite(e, stack, "", "")
					}
				case "Deviates", "RecordDeviation":
					ticket, ok1 := literal(n.Args[2])
					why, ok2 := literal(n.Args[3])
					if !ok1 || !ok2 {
						err = fmt.Errorf("%s: the ticket and the reason must be string literals", files.Position(n.Pos()))
					}
					cite(n.Args[1], stack, ticket, why)
				}
			}
			return true
		})
		return err
	})
	return cited, err
}

// testName returns the Test of a Citation, given the nodes around it.
func testName(stack []ast.Node) string {
	var names []string
	for _, n := range stack {
		switch n := n.(type) {
		case *ast.FuncDecl:
			names = append(names, n.Name.Name)
		case *ast.CompositeLit:
			for _, e := range n.Elts {
				if field, ok := e.(*ast.KeyValueExpr); ok {
					key, _ := field.Key.(*ast.Ident)
					if name, ok := literal(field.Value); ok && key != nil && key.Name == "name" {
						names = append(names, subtest(name))
					}
				}
			}
		case *ast.CallExpr:
			if _, f := selector(n.Fun); f != "Run" || len(n.Args) != 2 {
				continue
			}
			name, ok := literal(n.Args[0])
			if !ok {
				return strings.Join(names, "/")
			}
			names = append(names, subtest(name))
		}
	}
	return strings.Join(names, "/")
}

func subtest(name string) string { return strings.ReplaceAll(name, " ", "_") }

// selector returns x and name if e is x.name.
func selector(e ast.Expr) (x, name string) {
	if s, ok := e.(*ast.SelectorExpr); ok {
		if x, ok := s.X.(*ast.Ident); ok {
			return x.Name, s.Sel.Name
		}
	}
	return "", ""
}

func literal(e ast.Expr) (value string, ok bool) {
	l, ok := e.(*ast.BasicLit)
	if !ok || l.Kind != token.STRING {
		return "", false
	}
	value, err := strconv.Unquote(l.Value)
	return value, err == nil
}
