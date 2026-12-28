package autofix

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
)

// Resolve standard-library imports and selectors once per file. Only an
// existing finding can request a proposed edit at a specific line.
type goFile struct {
	edits map[int]map[string][]Edit
}

func (s *Source) goEdits(i Issue) []Edit {
	if s.goInfo == nil {
		s.goInfo = s.parseGo()
	}
	return s.goInfo.edits[i.Line][i.Rule]
}

func (s *Source) parseGo() *goFile {
	info := &goFile{edits: map[int]map[string][]Edit{}}
	files := token.NewFileSet()
	tree, err := parser.ParseFile(files, s.file, strings.Join(s.lines, "\n"), 0)
	if err != nil {
		return info
	}
	positions := files.File(tree.Pos())
	// Use physical positions. A //line directive must never move a proposal.
	line := func(at token.Pos) int { return positions.PositionFor(at, false).Line }
	column := func(at token.Pos) int { return positions.PositionFor(at, false).Column - 1 }
	imports := map[string]*ast.ImportSpec{}
	counts := map[string]int{}
	for _, im := range tree.Imports {
		name, err := strconv.Unquote(im.Path.Value)
		if err != nil || im.Name != nil {
			return info
		}
		imports[name] = im
	}
	ast.Inspect(tree, func(node ast.Node) bool {
		if ident, ok := node.(*ast.Ident); ok {
			counts[ident.Name]++
		}
		return true
	})
	add := func(n int, id string, edits ...Edit) {
		if info.edits[n] == nil {
			info.edits[n] = map[string][]Edit{}
		}
		if _, exists := info.edits[n][id]; exists {
			info.edits[n][id] = nil
			return
		}
		info.edits[n][id] = edits
	}
	replace := func(begin, end token.Pos, value string) (Edit, bool) {
		n := line(begin)
		if line(end) != n || n < 1 || n > len(s.lines) {
			return Edit{}, false
		}
		old := s.at(n)
		a, b := column(begin), column(end)
		if a < 0 || b < a || b > len(old) || strings.Contains(old, "//") || strings.Contains(old, "/*") {
			return Edit{}, false
		}
		return Edit{n, old, old[:a] + value + old[b:]}, true
	}
	ast.Inspect(tree, func(node ast.Node) bool {
		switch v := node.(type) {
		case *ast.CompositeLit:
			sel, ok := v.Type.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Config" || imports["crypto/tls"] == nil {
				break
			}
			pkg, ok := sel.X.(*ast.Ident)
			if !ok || pkg.Name != "tls" || pkg.Obj != nil {
				break
			}
			for _, elt := range v.Elts {
				pair, ok := elt.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				key, kok := pair.Key.(*ast.Ident)
				value, vok := pair.Value.(*ast.Ident)
				if !kok || !vok || key.Name != "InsecureSkipVerify" || value.Name != "true" || value.Obj != nil {
					continue
				}
				if edit, ok := replace(value.Pos(), value.End(), "false"); ok {
					add(edit.Line, "GO-TLS", edit)
				}
			}
		case *ast.CallExpr:
			selector, ok := v.Fun.(*ast.SelectorExpr)
			if !ok {
				break
			}
			pkg, ok := selector.X.(*ast.Ident)
			if !ok || pkg.Obj != nil || counts[pkg.Name] != 1 {
				break
			}
			var id, from, to, alias string
			switch pkg.Name {
			case "rand":
				if selector.Sel.Name != "Read" || len(v.Args) != 1 || counts["cryptorand"] != 0 {
					break
				}
				id, from, to, alias = "GO-WEAKRAND", "math/rand", "crypto/rand", "cryptorand"
			case "sha1", "md5":
				// Sum has a fixed-size array result. Changing its size can be a type
				// error, so only propose a streaming hash with the same hash.Hash API.
				if selector.Sel.Name != "New" || len(v.Args) != 0 || counts["sha256"] != 0 ||
					(imports["crypto/md5"] != nil && imports["crypto/sha1"] != nil) {
					break
				}
				id, from, to, alias = "GO-HASH", "crypto/"+pkg.Name, "crypto/sha256", "sha256"
			}
			im := imports[from]
			if id == "" || im == nil || imports[to] != nil {
				break
			}
			target := strconv.Quote(to)
			if id == "GO-WEAKRAND" {
				target = alias + " " + target
			}
			imp, ok1 := replace(im.Path.Pos(), im.Path.End(), target)
			call, ok2 := replace(pkg.Pos(), pkg.End(), alias)
			if ok1 && ok2 && imp.Line != call.Line {
				add(call.Line, id, imp, call)
			}
		}
		return true
	})
	return info
}
