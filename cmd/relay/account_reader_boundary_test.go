// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

func TestMailAccountReadBoundary(t *testing.T) {
	const module = "github.com/comail-atproto/comail-relay"
	const cmdPath = module + "/cmd/relay"
	const relayPath = module + "/pkg/relay"
	const storePath = module + "/pkg/relaystore"
	const adminPath = module + "/pkg/admin"

	exceptions := map[string][]string{
		// Reports account settings and available destinations without routing mail.
		"(*" + cmdPath + ".memberBounceReporting).GetBounceReporting": {"GetMember", "ResolveAlias"},
		// Verifies a synthetic member exists before issuing a staging session.
		"(*" + cmdPath + ".devHandler).handleMintSession": {"GetMember"},
		// Projects Osprey events into policy notifications.
		"(*" + relayPath + ".OspreyEventConsumer).notifyPolicyTransitions": {"GetMemberPolicyContext"},
	}
	adminFunctions := []string{
		"(*" + adminPath + ".API).SendTestEmail",
		"(*" + adminPath + ".API).handleDomainSendTest",
	}

	out, err := exec.Command("go", "list", "-mod=readonly", "-export", "-deps", "-json", ".", relayPath, adminPath).Output()
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			t.Fatalf("list packages: %v\n%s", err, exit.Stderr)
		}
		t.Fatalf("list packages: %v", err)
	}
	type sourcePackage struct {
		Dir, ImportPath, Export string
		GoFiles                 []string
	}
	packages := map[string]sourcePackage{}
	decoder := json.NewDecoder(bytes.NewReader(out))
	for {
		var pkg sourcePackage
		if err := decoder.Decode(&pkg); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		packages[pkg.ImportPath] = pkg
	}

	fset := token.NewFileSet()
	config := types.Config{Importer: importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		return os.Open(packages[path].Export)
	})}
	store, err := config.Importer.Import(storePath)
	if err != nil {
		t.Fatal(err)
	}
	storeType := types.NewPointer(store.Scope().Lookup("Store").Type())
	relay, err := config.Importer.Import(relayPath)
	if err != nil {
		t.Fatal(err)
	}
	accountReader := relay.Scope().Lookup("AccountReader").Type()
	accountMethods := types.NewMethodSet(accountReader)

	for _, path := range []string{cmdPath, relayPath, adminPath} {
		pkg := packages[path]
		files := make([]*ast.File, 0, len(pkg.GoFiles))
		for _, name := range pkg.GoFiles {
			file, err := parser.ParseFile(fset, filepath.Join(pkg.Dir, name), nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, file)
		}
		info := &types.Info{
			Defs:       map[*ast.Ident]types.Object{},
			Selections: map[*ast.SelectorExpr]*types.Selection{},
		}
		if _, err := config.Check(path, fset, files, info); err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			for _, decl := range file.Decls {
				var function string
				if fn, ok := decl.(*ast.FuncDecl); ok {
					function = info.Defs[fn.Name].(*types.Func).FullName()
				}
				if path == adminPath && !slices.Contains(adminFunctions, function) {
					continue
				}
				ast.Inspect(decl, func(node ast.Node) bool {
					selector, ok := node.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					selection := info.Selections[selector]
					if selection == nil {
						return true
					}
					method, ok := selection.Obj().(*types.Func)
					if ok && accountMethods.Lookup(nil, method.Name()) != nil &&
						types.Identical(method.Type().(*types.Signature).Recv().Type(), storeType) &&
						!slices.Contains(exceptions[function], method.Name()) {
						t.Errorf("%s: %s must go through relay.AccountReader", fset.Position(selector.Pos()), method.Name())
					}
					return true
				})
			}
		}
	}
}
