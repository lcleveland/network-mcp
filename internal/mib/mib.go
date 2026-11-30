// Package mib maps MIB names to numeric OIDs and back, offline, with gomib.
// Load once at startup, then only OID and Name.
//
// mibs/ holds net-snmp's IETF and IANA MIB modules (nixpkgs net-snmp
// 5.9.5.2, share/snmp/mibs, without the NET-SNMP-* and UCD-* modules), each
// with its own copyright notice, and net-snmp's COPYING. ENTITY-MIB,
// IANA-ENTITY-MIB, UUID-TC-MIB, P-BRIDGE-MIB, Q-BRIDGE-MIB and their import
// chain (RMON2-MIB, TOKEN-RING-RMON-MIB, RFC1271-MIB) come from the RFCs and
// the IANA registry; see NOTICE. RFC1271-MIB's import RFC1158-MIB is left out
// (it would redefine MIB-II), so its DisplayString stays unresolved.
package mib

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/golangsnmp/gomib"
	gm "github.com/golangsnmp/gomib/mib"
)

//go:embed mibs/*.txt
var embedded embed.FS

// parseCodes are gomib's lexer and parser diagnostics.
var parseCodes = map[string]bool{
	"parse-error": true, "unexpected-character": true, "unterminated-string": true,
	"unterminated-hex-bin-string": true, "missing-hex-bin-suffix": true,
}

// tree is the last tree Load built; it is read-only once stored.
var tree atomic.Pointer[gm.Mib]

// Load parses every operator module in dirs, then the embedded set; an
// operator module of the same name wins. Any module that fails to parse is
// an error, and the previous tree stays in place.
func Load(dirs ...string) error {
	sub, _ := fs.Sub(embedded, "mibs")
	type file struct {
		dir, name string
		mods      []string
	}
	var srcs []gomib.Source
	var files []file
	add := func(dir string, fsys fs.FS) ([]string, error) {
		ents, err := fs.ReadDir(fsys, ".")
		if err != nil {
			return nil, fmt.Errorf("MIB dir %s: %w", dir, err)
		}
		var paths []string
		for _, e := range ents {
			stem, ext, _ := strings.Cut(e.Name(), ".")
			if e.IsDir() || !(ext == "" || ext == "txt" || ext == "mib" || ext == "my" || ext == "mi2") {
				continue
			}
			b, err := fs.ReadFile(fsys, e.Name())
			if err != nil {
				return nil, fmt.Errorf("MIB dir %s: %w", dir, err)
			}
			mods := gomib.ScanModuleNames(b)
			if len(mods) == 0 {
				return nil, fmt.Errorf("MIB dir %s: module %s (file %s) failed to parse or load", dir, stem, e.Name())
			}
			files, paths = append(files, file{dir, e.Name(), mods}), append(paths, filepath.Join(dir, e.Name()))
		}
		return paths, nil
	}
	for _, d := range dirs {
		paths, err := add(d, os.DirFS(d))
		if err != nil {
			return err
		}
		if len(paths) > 0 {
			// Files, not FS: only the top level, as listed above
			src, err := gomib.Files(paths...)
			if err != nil {
				return fmt.Errorf("MIB dir %s: %w", d, err)
			}
			srcs = append(srcs, src)
		}
	}
	if _, err := add("embedded", sub); err != nil {
		return err
	}
	srcs = append(srcs, gomib.FS("embedded", sub))
	m, err := gomib.Load(context.Background(), gomib.WithSource(srcs...))
	if err != nil {
		return fmt.Errorf("MIB modules failed to load: %w", err)
	}
	// gomib loads past syntax errors; gosmi refused such a module, so this does too.
	// Unresolved imports and lint findings stay tolerated, as with gosmi.
	bad := map[string]string{}
	for _, d := range m.Diagnostics() {
		if parseCodes[d.Code] {
			bad[d.Module] = d.String()
		}
	}
	for _, f := range files {
		for _, n := range f.mods {
			if m.Module(n) == nil || bad[n] != "" {
				return fmt.Errorf("MIB dir %s: module %s (file %s) failed to parse or load %s", f.dir, n, f.name, bad[n])
			}
		}
	}
	tree.Store(m)
	return nil
}

// OID turns "IF-MIB::ifDescr.1", "ifDescr.1" or a numeric OID (leading dot
// optional) into a dotted numeric OID without the leading dot.
func OID(s string) (string, error) {
	s = strings.TrimPrefix(strings.TrimSpace(s), ".")
	if numeric(s) {
		return s, nil
	}
	mod, name, qualified := strings.Cut(s, "::")
	if !qualified {
		mod, name = "", s
	}
	name, suffix, _ := strings.Cut(name, ".")
	if name == "" || suffix != "" && !numeric(suffix) {
		return "", fmt.Errorf("bad OID %q: want MODULE::name[.index], name[.index] or numeric", s)
	}
	var n *gm.Node
	switch m := tree.Load(); {
	case m == nil:
	case !qualified:
		n = m.Node(name)
	case m.Module(mod) != nil:
		n = m.Module(mod).Node(name)
	}
	if n == nil {
		return "", fmt.Errorf("unknown MIB name %q; use a numeric OID or a name from a loaded module", s)
	}
	oid := n.OID().String()
	if suffix != "" {
		oid += "." + suffix
	}
	return oid, nil
}

// Name renders a numeric OID as MODULE::node plus any index, by its longest
// known prefix, or "" when no loaded module covers it.
func Name(oid string) string {
	m := tree.Load()
	o, err := gm.ParseOID(strings.TrimPrefix(oid, "."))
	if m == nil || err != nil || len(o) == 0 {
		return ""
	}
	n := m.LongestPrefixByOID(o)
	if n == nil || n.Name() == "" || n.Module() == nil {
		return ""
	}
	name := n.Module().Name() + "::" + n.Name()
	for _, x := range o[len(n.OID()):] {
		name += "." + strconv.FormatUint(uint64(x), 10)
	}
	return name
}

// numeric reports whether s is a dotted list of sub-identifiers.
func numeric(s string) bool {
	for p := range strings.SplitSeq(s, ".") {
		// canonical only: "018" would slip past the denied-subtree prefix check
		if _, err := strconv.ParseUint(p, 10, 32); err != nil || len(p) > 1 && p[0] == '0' {
			return false
		}
	}
	return s != ""
}
