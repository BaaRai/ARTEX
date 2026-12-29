package binaryintel

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const (
	dynamicBase   = 0x40
	highEntropyVA = 0x20
	nxCompat      = 0x100
	noSEH         = 0x400
	guardCF       = 0x4000
)

func TestPEHardening(t *testing.T) {
	kernel := []peImport{{dll: "KERNEL32.dll", names: []string{"ExitProcess"}}}
	for _, c := range []struct {
		check, state, detail string
		spec                 peSpec
	}{
		{"aslr", Present, "DYNAMIC_BASE", peSpec{dllFlags: dynamicBase}},
		{"aslr", Absent, "not set", peSpec{}},
		{"aslr", Absent, "relocations were removed", peSpec{dllFlags: dynamicBase, flags: 1}},
		{"high_entropy_va", Present, "HIGH_ENTROPY_VA", peSpec{dllFlags: dynamicBase | highEntropyVA}},
		{"high_entropy_va", Absent, "not set", peSpec{dllFlags: dynamicBase}},
		{"high_entropy_va", Absent, "without ASLR", peSpec{dllFlags: highEntropyVA}},
		{"high_entropy_va", NotApplicable, "32-bit", peSpec{pe32: true, dllFlags: dynamicBase | highEntropyVA}},
		{"dep", Present, "NX_COMPAT", peSpec{dllFlags: nxCompat}},
		{"dep", Partial, "64-bit processes anyway", peSpec{}},
		{"dep", Absent, "not set", peSpec{pe32: true}},
		{"signature", Absent, "catalogue", peSpec{}},
		{"signature", Present, "not verified", peSpec{cert: make([]byte, 64)}},
		{"cfg", Absent, "not set", peSpec{config: true, guard: 0x100}},
		{"cfg", Partial, "does not say", peSpec{dllFlags: guardCF, config: true}},
		{"cfg", Partial, "does not say", peSpec{dllFlags: guardCF}},
		{"cfg", Present, "calls are checked", peSpec{dllFlags: guardCF, config: true, guard: 0x500}},
		{"cfg", Present, "calls are checked", peSpec{pe32: true, dllFlags: guardCF, config: true, guard: 0x100}},
		{"cfg", NotApplicable, "managed", peSpec{clr: 1, dllFlags: guardCF}},
		{"cfg", Absent, "not set", peSpec{clr: 2}}, // mixed code
		{"cet", Present, "CET_COMPAT", peSpec{exFlags: 1}},
		{"cet", Absent, "no CET_COMPAT", peSpec{exFlags: 2, pdb: "x.pdb"}},
		{"cet", NotApplicable, "x86", peSpec{machine: 0xaa64, exFlags: 1}},
		{"safe_seh", NotApplicable, "32-bit x86", peSpec{config: true, handlers: 2}},
		{"safe_seh", Present, "2 handlers", peSpec{pe32: true, config: true, handlers: 2}},
		{"safe_seh", Present, "NO_SEH", peSpec{pe32: true, dllFlags: noSEH}},
		{"safe_seh", Absent, "no handler table", peSpec{pe32: true, config: true, cookie: 1}},
		{"safe_seh", NotApplicable, "managed", peSpec{pe32: true, clr: 1}},
		{"gs_cookie", Present, "security cookie", peSpec{config: true, cookie: peBase + 0x3000}},
		{"gs_cookie", Present, "security cookie", peSpec{pe32: true, config: true, cookie: peBase + 0x3000}},
		{"gs_cookie", Present, "stack check function", peSpec{imports: []peImport{{dll: "libssp-0.dll", names: []string{"__stack_chk_fail"}}}}},
		{"gs_cookie", Absent, "no security cookie", peSpec{config: true, handlers: 1}},
		{"gs_cookie", Absent, "no security cookie", peSpec{rich: true}},
		{"gs_cookie", Unknown, "not a Microsoft build", peSpec{imports: kernel}},
	} {
		s, im := read(t, c.spec.build())
		noWarnings(t, s)
		if got := state(t, im, c.check); got.State != c.state || !strings.Contains(got.Detail, c.detail) {
			t.Errorf("%s: got %s (%s), want %s (%s)", c.check, got.State, got.Detail, c.state, c.detail)
		}
		if len(im.Hardening) != 8 {
			t.Errorf("%d checks", len(im.Hardening))
		}
	}
}

func TestPEFacts(t *testing.T) {
	for _, pe32 := range []bool{false, true} {
		for _, small := range []bool{false, true} {
			s, im := read(t, peSpec{pe32: pe32, smallAlign: small, flags: 0x2000, pdb: `C:\Users\builder\src\agent.pdb`, rich: true,
				imports: []peImport{
					{dll: "KERNEL32.dll", names: []string{"CreateProcessW", "LoadLibraryExA", "ExitProcess"}},
					{dll: "WS2_32.dll", names: []string{"#23", "#115"}},
					{dll: "ADVAPI32.dll", names: []string{"RegSetValueExW"}, delay: true},
				}, exports: []string{"DllMain", "Aaa"}, unnamed: 2}.build())
			noWarnings(t, s)
			arch, bits := "x86_64", 64
			if pe32 {
				arch, bits = "x86", 32
			}
			if s.Format != "pe" || im.Arch != arch || im.Bits != bits || im.ByteOrder != "little" || im.Type != "shared_library" ||
				im.Linking != "dynamic" || im.Symbols != "stripped" || im.SectionTotal != 2 {
				t.Errorf("identity %+v", im)
			}
			if want := (ABI{Subsystem: "windows_console", MinOS: "6.1"}); im.ABI != want {
				t.Errorf("abi %+v", im.ABI)
			}
			if im.Build.PDB != "agent.pdb" {
				t.Errorf("pdb %q", im.Build.PDB)
			}
			if !slices.Equal(im.Libraries, []string{"advapi32.dll", "kernel32.dll", "ws2_32.dll"}) {
				t.Errorf("libraries %q", im.Libraries)
			}
			want := []ImportGroup{{"command_execution", []string{"CreateProcess"}, 1}, {"dynamic_code", []string{"LoadLibraryEx"}, 1},
				{"network", []string{"ws2_32.dll#115", "ws2_32.dll#23"}, 2}, {"system_configuration", []string{"RegSetValueEx"}, 1}}
			if im.ImportTotal != 6 || !reflect.DeepEqual(im.Imports, want) {
				t.Errorf("%d imports %v", im.ImportTotal, im.Imports)
			}
			if im.ExportTotal != 4 || !slices.Equal(im.Exports, []string{"Aaa", "DllMain"}) {
				t.Errorf("%d exports %q", im.ExportTotal, im.Exports)
			}
			if h, _ := hintOf(im, "Microsoft C/C++"); h.Kind != "compiler" || h.Evidence != "Rich header with 2 tools, highest build 33133" {
				t.Errorf("rich header %+v", h)
			}
			if h, _ := hintOf(im, "PE linker"); h.Version != "14.36" {
				t.Errorf("linker %+v", h)
			}
		}
	}
}

func TestPETypes(t *testing.T) {
	ntoskrnl := []peImport{{dll: "ntoskrnl.exe", names: []string{"IoCreateDevice"}}}
	for _, c := range []struct {
		typ, subsystem string
		spec           peSpec
	}{
		{"executable", "windows_console", peSpec{}},
		{"executable", "windows_gui", peSpec{subsystem: 2}},
		{"driver", "native", peSpec{subsystem: 1, imports: ntoskrnl}},
		{"executable", "native", peSpec{subsystem: 1}},
		{"executable", "windows_console", peSpec{imports: ntoskrnl}},
		{"driver", "efi_runtime_driver", peSpec{subsystem: 12}},
		{"executable", "", peSpec{subsystem: 99}},
	} {
		if _, im := read(t, c.spec.build()); im.Type != c.typ || im.ABI.Subsystem != c.subsystem {
			t.Errorf("%s %s, want %s %s", im.Type, im.ABI.Subsystem, c.typ, c.subsystem)
		}
	}
}

func TestPEManagedAndSymbols(t *testing.T) {
	s, im := read(t, peSpec{clr: 1, coff: []string{".debug_information"}, extra: []extraSection{{name: "/4", data: []byte("x"), flags: 0xe0000020}}}.build())
	noWarnings(t, s)
	if h, _ := hintOf(im, ".NET"); h.Kind != "runtime" || h.Version != "v4.0.30319" {
		t.Errorf("runtime %+v", h)
	}
	if im.Symbols != Present {
		t.Errorf("symbols %s", im.Symbols)
	}
	if len(im.Sections) != 1 || im.Sections[0].Name != ".debug_information" {
		t.Errorf("long section name: %+v", im.Sections)
	}
}

// Certificates carry the addresses of their authority. They say nothing about
// the program.
func TestPECertificateAddresses(t *testing.T) {
	spec := peSpec{data: []byte("https://api.vendor.test/v1\x00"), cert: []byte("0\x82\x01https://pki.authority.test/cps\x00")}
	s, _ := read(t, spec.build())
	if len(s.Endpoints) != 1 || s.Endpoints[0].Host != "api.vendor.test" {
		t.Errorf("endpoints %+v", s.Endpoints)
	}
}

func TestPEDamagedHeaders(t *testing.T) {
	spec := peSpec{pe32: true, dllFlags: guardCF, config: true, cookie: 1, pdb: "a.pdb", clr: 2, exports: []string{"F"}, cert: make([]byte, 32),
		imports: []peImport{{dll: "a.dll", names: []string{"system"}}}}
	good := spec.build()
	le := binary.LittleEndian
	pe := bytes.Index(good, []byte("PE\x00\x00"))
	dir := func(b []byte, i int, addr uint32) { le.PutUint32(b[pe+24+96+8*i:], addr) }
	for _, c := range []struct {
		name, warning, check string
		change               func(b []byte)
	}{
		{"optional header size", "optional header", "aslr", func(b []byte) { le.PutUint16(b[pe+20:], 40) }},
		{"section count", "section headers", "", func(b []byte) { le.PutUint16(b[pe+6:], 0xffff) }},
		{"imports", "import directory", "", func(b []byte) { dir(b, 1, 0x7000000) }},
		{"exports", "export directory", "", func(b []byte) { dir(b, 0, 0x7000000) }},
		{"load configuration", "load configuration", "gs_cookie", func(b []byte) { dir(b, 10, 0x7000000) }},
		{"load configuration", "load configuration", "cfg", func(b []byte) { dir(b, 10, 0x7000000) }},
		{"load configuration", "load configuration", "safe_seh", func(b []byte) { dir(b, 10, 0x7000000) }},
		{"debug", "debug directory", "", func(b []byte) { dir(b, 6, 0x7000000) }},
		{"runtime", "runtime header", "", func(b []byte) { dir(b, 14, 0x7000000) }},
		{"certificates", "", "signature", func(b []byte) { dir(b, 4, 0x7000000) }},
	} {
		b := slices.Clone(good)
		c.change(b)
		s, im := read(t, b)
		if c.warning != "" && !slices.Contains(s.Warnings, "could not read: "+c.warning) {
			t.Errorf("%s: warnings %q", c.name, s.Warnings)
		}
		if c.check != "" {
			if got := state(t, im, c.check); got.State != Unknown {
				t.Errorf("%s: %s is %s (%s)", c.name, c.check, got.State, got.Detail)
			}
		}
	}
}
