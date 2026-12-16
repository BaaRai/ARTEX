package android

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"testing"
)

// dexTBuilder assembles a small DEX file for the tests: the header, the
// string, type, method and class tables, class data and code items. It writes
// only what the reference pass reads; the checksum, the signature, the map
// list, the prototypes and the fields are left empty.
type dexTBuilder struct {
	strs    []string
	strIdx  map[string]uint32
	types   []uint32
	typeIdx map[string]uint32
	methods []dexTMethodRef
	classes []*dexTClass

	// Offsets of the last build, for tests that damage a file on purpose.
	codeOffs      []uint32
	classDataOffs []uint32
}

type dexTMethodRef struct {
	class uint16
	name  uint32
}

type dexTClass struct {
	desc    string
	source  string
	direct  []dexTCode
	virtual []dexTCode
	noData  bool
}

type dexTCode struct {
	method uint16
	insns  []uint16
}

func newDexT() *dexTBuilder {
	return &dexTBuilder{strIdx: map[string]uint32{}, typeIdx: map[string]uint32{}}
}

func (b *dexTBuilder) str(s string) uint32 {
	if i, ok := b.strIdx[s]; ok {
		return i
	}
	b.strIdx[s] = uint32(len(b.strs))
	b.strs = append(b.strs, s)
	return b.strIdx[s]
}

func (b *dexTBuilder) typ(desc string) uint32 {
	if i, ok := b.typeIdx[desc]; ok {
		return i
	}
	b.typeIdx[desc] = uint32(len(b.types))
	b.types = append(b.types, b.str(desc))
	return b.typeIdx[desc]
}

// method returns the index of the reference to class->name, adding it once.
func (b *dexTBuilder) method(class, name string) uint16 {
	ref := dexTMethodRef{class: uint16(b.typ(class)), name: b.str(name)}
	for i, m := range b.methods {
		if m == ref {
			return uint16(i)
		}
	}
	b.methods = append(b.methods, ref)
	return uint16(len(b.methods) - 1)
}

func (b *dexTBuilder) class(desc, source string) *dexTClass {
	c := &dexTClass{desc: desc, source: source}
	b.typ(desc)
	if source != "" {
		b.str(source)
	}
	b.classes = append(b.classes, c)
	return c
}

// add defines a virtual method of the class whose body is the given parts.
func (c *dexTClass) add(b *dexTBuilder, name string, parts ...[]uint16) {
	c.virtual = append(c.virtual, dexTCode{method: b.method(c.desc, name), insns: dexTJoin(parts...)})
}

// addDirect defines a direct method (a constructor or a static method).
func (c *dexTClass) addDirect(b *dexTBuilder, name string, parts ...[]uint16) {
	c.direct = append(c.direct, dexTCode{method: b.method(c.desc, name), insns: dexTJoin(parts...)})
}

func dexTJoin(parts ...[]uint16) []uint16 {
	var out []uint16
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func dexTULEB(v uint32) []byte {
	var out []byte
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			out = append(out, b|0x80)
			continue
		}
		return append(out, b)
	}
}

func (b *dexTBuilder) build() []byte {
	u16 := func(dst []byte, v uint16) []byte { return binary.LittleEndian.AppendUint16(dst, v) }
	u32 := func(dst []byte, v uint32) []byte { return binary.LittleEndian.AppendUint32(dst, v) }

	stringIDs := dexHeaderSize
	typeIDs := stringIDs + 4*len(b.strs)
	methodIDs := typeIDs + 4*len(b.types)
	classDefs := methodIDs + 8*len(b.methods)
	dataStart := classDefs + 32*len(b.classes)

	var data []byte
	here := func() uint32 { return uint32(dataStart + len(data)) }

	strOffs := make([]uint32, len(b.strs))
	for i, s := range b.strs {
		strOffs[i] = here()
		data = append(data, dexTULEB(uint32(len(s)))...)
		data = append(data, s...)
		data = append(data, 0)
	}

	b.codeOffs, b.classDataOffs = nil, nil
	writeCode := func(list []dexTCode) []uint32 {
		offs := make([]uint32, len(list))
		for i, code := range list {
			for len(data)%4 != 0 {
				data = append(data, 0)
			}
			offs[i] = here()
			b.codeOffs = append(b.codeOffs, offs[i])
			data = u16(data, 4) // registers_size
			data = u16(data, 0) // ins_size
			data = u16(data, 0) // outs_size
			data = u16(data, 0) // tries_size
			data = u32(data, 0) // debug_info_off
			data = u32(data, uint32(len(code.insns)))
			for _, unit := range code.insns {
				data = u16(data, unit)
			}
		}
		return offs
	}
	writeList := func(list []dexTCode, offs []uint32) {
		order := make([]int, len(list))
		for i := range order {
			order[i] = i
		}
		sort.Slice(order, func(x, y int) bool { return list[order[x]].method < list[order[y]].method })
		prev := uint32(0)
		for _, i := range order {
			data = append(data, dexTULEB(uint32(list[i].method)-prev)...)
			data = append(data, dexTULEB(1)...) // access_flags
			data = append(data, dexTULEB(offs[i])...)
			prev = uint32(list[i].method)
		}
	}
	classDataOff := make([]uint32, len(b.classes))
	for i, c := range b.classes {
		if c.noData {
			continue
		}
		directOffs := writeCode(c.direct)
		virtualOffs := writeCode(c.virtual)
		classDataOff[i] = here()
		b.classDataOffs = append(b.classDataOffs, classDataOff[i])
		data = append(data, dexTULEB(0)...) // static fields
		data = append(data, dexTULEB(0)...) // instance fields
		data = append(data, dexTULEB(uint32(len(c.direct)))...)
		data = append(data, dexTULEB(uint32(len(c.virtual)))...)
		writeList(c.direct, directOffs)
		writeList(c.virtual, virtualOffs)
	}

	out := make([]byte, 0, dataStart+len(data))
	out = append(out, "dex\n035\x00"...)
	out = u32(out, 0)                      // checksum
	out = append(out, make([]byte, 20)...) // signature
	out = u32(out, uint32(dataStart+len(data)))
	out = u32(out, dexHeaderSize)
	out = u32(out, dexEndianConstant)
	out = u32(out, 0) // link_size
	out = u32(out, 0) // link_off
	out = u32(out, 0) // map_off
	out = u32(out, uint32(len(b.strs)))
	out = u32(out, uint32(stringIDs))
	out = u32(out, uint32(len(b.types)))
	out = u32(out, uint32(typeIDs))
	out = u32(out, 0) // proto_ids_size
	out = u32(out, 0) // proto_ids_off
	out = u32(out, 0) // field_ids_size
	out = u32(out, 0) // field_ids_off
	out = u32(out, uint32(len(b.methods)))
	out = u32(out, uint32(methodIDs))
	out = u32(out, uint32(len(b.classes)))
	out = u32(out, uint32(classDefs))
	out = u32(out, uint32(len(data)))
	out = u32(out, uint32(dataStart))
	for _, off := range strOffs {
		out = u32(out, off)
	}
	for _, sidx := range b.types {
		out = u32(out, sidx)
	}
	for _, m := range b.methods {
		out = u16(out, m.class)
		out = u16(out, 0) // proto_idx
		out = u32(out, m.name)
	}
	for i, c := range b.classes {
		out = u32(out, b.typeIdx[c.desc])
		out = u32(out, 1)          // access_flags
		out = u32(out, dexNoIndex) // superclass_idx
		out = u32(out, 0)          // interfaces_off
		if c.source == "" {
			out = u32(out, dexNoIndex)
		} else {
			out = u32(out, b.strIdx[c.source])
		}
		out = u32(out, 0) // annotations_off
		out = u32(out, classDataOff[i])
		out = u32(out, 0) // static_values_off
	}
	return append(out, data...)
}

// dexTConstString encodes const-string vReg, string@idx.
func dexTConstString(reg uint16, idx uint32) []uint16 { return []uint16{0x1a | reg<<8, uint16(idx)} }

// dexTConstStringJumbo encodes const-string/jumbo vReg, string@idx.
func dexTConstStringJumbo(reg uint16, idx uint32) []uint16 {
	return []uint16{0x1b | reg<<8, uint16(idx), uint16(idx >> 16)}
}

// dexTInvoke encodes an invoke with a register list (opcodes 0x6e to 0x72) of
// at most five registers: A|G|op, method, F|E|D|C.
func dexTInvoke(op uint16, method uint16, regs ...uint16) []uint16 {
	u0, u2 := op|uint16(len(regs))<<12, uint16(0)
	for i, r := range regs {
		if i < 4 {
			u2 |= r << (4 * i)
		} else {
			u0 |= r << 8
		}
	}
	return []uint16{u0, method, u2}
}

// dexTInvokeRange encodes an invoke with a register range (opcodes 0x74 to
// 0x78): count|op, method, first register.
func dexTInvokeRange(op uint16, method uint16, first, count uint16) []uint16 {
	return []uint16{op | count<<8, method, first}
}

func dexTNops(n int) []uint16 { return make([]uint16, n) }

var dexTReturnVoid = []uint16{0x000e}

const dexTManifest = `<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app"><application/></manifest>`

func dexTScan(files ...[]byte) *CodeAnchors {
	st := newCodeAnchorScan()
	for i, data := range files {
		name := "classes.dex"
		if i > 0 {
			name = fmt.Sprintf("classes%d.dex", i+1)
		}
		st.scan(name, data)
	}
	return st.result()
}

func TestCodeAnchorsFindCallers(t *testing.T) {
	b := newDexT()
	cipher := b.method("Ljavax/crypto/Cipher;", "getInstance")
	digest := b.method("Ljava/security/MessageDigest;", "getInstance")
	logD := b.method("Landroid/util/Log;", "d")
	jsIface := b.method("Lcom/example/app/MyWebView;", "addJavascriptInterface")
	jsEnabled := b.method("Landroid/webkit/WebSettings;", "setJavaScriptEnabled")
	prefs := b.method("Lcom/example/app/WebActivity;", "getSharedPreferences")
	helper := b.method("Lcom/example/app/Unrelated;", "helper")
	registry := b.method("Lcom/example/app/Registry;", "getInstance")

	box := b.class("Lcom/example/app/CryptoBox;", "CryptoBox.java")
	box.add(b, "seal",
		dexTConstString(0, b.str("AES/ECB/PKCS5Padding")), dexTInvoke(0x71, cipher, 0),
		dexTConstString(1, b.str("MD5")), dexTInvoke(0x71, digest, 1),
		dexTInvoke(0x71, registry), dexTReturnVoid)
	web := b.class("Lcom/example/app/WebActivity;", "WebActivity.kt")
	web.add(b, "onCreate",
		dexTInvoke(0x6e, jsIface, 4, 5, 6), dexTInvoke(0x6e, jsEnabled, 7, 8),
		dexTConstStringJumbo(3, b.str("session")), dexTInvokeRange(0x74, prefs, 2, 3),
		dexTInvoke(0x71, logD), dexTInvoke(0x71, logD), dexTReturnVoid)
	lib := b.class("Landroidx/core/util/LogWriter;", "")
	lib.addDirect(b, "flush", dexTInvoke(0x71, logD), dexTReturnVoid)
	unrelated := b.class("Lcom/example/app/Unrelated;", "Unrelated.java")
	unrelated.add(b, "loadLater", dexTInvoke(0x70, helper), dexTReturnVoid)
	b.class("Lcom/example/app/Callback;", "Callback.java").noData = true

	b2 := newDexT()
	logD2 := b2.method("Landroid/util/Log;", "d")
	uploader := b2.class("Lcom/example/app/sync/Uploader;", "Uploader.java")
	uploader.add(b2, "run", dexTInvoke(0x71, logD2), dexTReturnVoid)

	apk := buildZip(t, map[string][]byte{
		"AndroidManifest.xml": []byte(dexTManifest),
		"classes.dex":         b.build(),
		"classes2.dex":        b2.build(),
	})
	s, err := ParseAPK(apk)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	onCreate := CodeCaller{Class: "com.example.app.WebActivity", Method: "onCreate", SourceFile: "WebActivity.kt", Dex: "classes.dex"}
	seal := CodeCaller{Class: "com.example.app.CryptoBox", Method: "seal", SourceFile: "CryptoBox.java", Dex: "classes.dex"}
	want := &CodeAnchors{
		DexFiles:       2,
		ClassesScanned: 6,
		MethodsScanned: 5,
		Anchors: []CodeAnchor{
			{RiskArea: "insecure_logging", API: "android.util.Log.d", CallSites: 4, CallerMethods: 3, Callers: []CodeCaller{
				onCreate,
				{Class: "com.example.app.sync.Uploader", Method: "run", SourceFile: "Uploader.java", Dex: "classes2.dex"},
				{Class: "androidx.core.util.LogWriter", Method: "flush", Dex: "classes.dex", Library: true},
			}},
			{RiskArea: "insecure_storage", API: "android.content.Context.getSharedPreferences", CallSites: 1, CallerMethods: 1,
				Callers: []CodeCaller{onCreate}, StringArgs: []StringCount{{Value: "session", Count: 1}}},
			{RiskArea: "weak_crypto", API: "java.security.MessageDigest.getInstance", CallSites: 1, CallerMethods: 1,
				Callers: []CodeCaller{seal}, StringArgs: []StringCount{{Value: "MD5", Count: 1}}},
			{RiskArea: "weak_crypto", API: "javax.crypto.Cipher.getInstance", CallSites: 1, CallerMethods: 1,
				Callers: []CodeCaller{seal}, StringArgs: []StringCount{{Value: "AES/ECB/PKCS5Padding", Count: 1}}},
			{RiskArea: "webview", API: "android.webkit.WebSettings.setJavaScriptEnabled", CallSites: 1, CallerMethods: 1,
				Callers: []CodeCaller{onCreate}},
			{RiskArea: "webview", API: "android.webkit.WebView.addJavascriptInterface", CallSites: 1, CallerMethods: 1,
				Callers: []CodeCaller{onCreate}},
		},
	}
	if !reflect.DeepEqual(s.CodeAnchors, want) {
		got, _ := json.MarshalIndent(s.CodeAnchors, "", "  ")
		t.Fatalf("code_anchors = %s", got)
	}
}

// Switch and array tables live in the instruction stream. Their content must
// never be read as instructions, and the walk must resume right after them.
func TestCodeAnchorsSkipDataTables(t *testing.T) {
	b := newDexT()
	cipher := b.method("Ljavax/crypto/Cipher;", "getInstance")
	logE := b.method("Landroid/util/Log;", "e")
	c := b.class("Lcom/example/app/Tables;", "Tables.java")
	c.add(b, "fill",
		dexTInvoke(0x71, logE),
		dexTReturnVoid,
		[]uint16{0x0300, 2, 3, 0, 0x1071, cipher, 0x0000},
		[]uint16{0x0100, 2, 0, 0, 0x1071, cipher, 0x1071, cipher},
		[]uint16{0x0200, 1, 0x1071, cipher, 0x1071, cipher},
		dexTInvoke(0x71, logE),
		dexTReturnVoid)
	res := dexTScan(b.build())
	if res == nil || len(res.Anchors) != 1 {
		t.Fatalf("anchors = %+v", res)
	}
	if a := res.Anchors[0]; a.API != "android.util.Log.e" || a.CallSites != 2 || a.CallerMethods != 1 {
		t.Errorf("anchor = %+v, want two calls of Log.e and nothing from the tables", a)
	}

	// A table that claims to run past the method ends the walk of that method.
	b = newDexT()
	cipher = b.method("Ljavax/crypto/Cipher;", "getInstance")
	c = b.class("Lcom/example/app/Tables;", "")
	c.add(b, "broken", []uint16{0x0300, 0xffff, 0xffff, 0xffff}, dexTInvoke(0x71, cipher))
	c.add(b, "unused", []uint16{0x003e}, dexTInvoke(0x71, cipher))
	c.add(b, "odd", []uint16{0x0400}, dexTInvoke(0x71, cipher))
	if res := dexTScan(b.build()); res == nil || len(res.Anchors) != 0 || res.MethodsScanned != 3 {
		t.Errorf("a method the walk cannot size gave anchors: %+v", res)
	}
}

func TestCodeAnchorsCallerCapAndOrder(t *testing.T) {
	b := newDexT()
	logW := b.method("Landroid/util/Log;", "w")
	// Declared in reverse order, with two library classes first whose names
	// sort before the application's, so the listing order can come neither from
	// the order of the file nor from the class names alone.
	for _, desc := range []string{"Landroidx/core/util/Pools;", "Landroid/support/v4/Compat;"} {
		b.class(desc, "").add(b, "log", dexTInvoke(0x71, logW), dexTReturnVoid)
	}
	const appClasses = 28
	for i := appClasses - 1; i >= 0; i-- {
		c := b.class(fmt.Sprintf("Lcom/example/app/C%02d;", i), "")
		c.add(b, "run", dexTInvoke(0x71, logW), dexTInvoke(0x71, logW), dexTReturnVoid)
	}
	res := dexTScan(b.build())
	if res == nil || len(res.Anchors) != 1 {
		t.Fatalf("anchors = %+v", res)
	}
	a := res.Anchors[0]
	if a.CallSites != 2*appClasses+2 || a.CallerMethods != appClasses+2 {
		t.Errorf("totals = %d call sites, %d methods", a.CallSites, a.CallerMethods)
	}
	if len(a.Callers) != maxAnchorCallers || !a.CallersTruncated {
		t.Fatalf("callers = %d, truncated = %v", len(a.Callers), a.CallersTruncated)
	}
	for i, c := range a.Callers {
		if want := fmt.Sprintf("com.example.app.C%02d", i); c.Class != want || c.Library {
			t.Fatalf("caller %d = %+v, want %s", i, c, want)
		}
	}
}

// Method indexes in class data are stored as differences from the previous
// method of the same list; every caller must still get its own name.
func TestCodeAnchorsMethodNames(t *testing.T) {
	b := newDexT()
	logI := b.method("Landroid/util/Log;", "i")
	b.method("Lcom/example/app/Other;", "pad1")
	c := b.class("Lcom/example/app/Steps;", "Steps.java")
	c.addDirect(b, "<init>", dexTReturnVoid)
	c.add(b, "alpha", dexTInvoke(0x71, logI), dexTReturnVoid)
	b.method("Lcom/example/app/Other;", "pad2")
	b.method("Lcom/example/app/Other;", "pad3")
	c.add(b, "beta", dexTReturnVoid)
	c.add(b, "gamma", dexTInvoke(0x71, logI), dexTReturnVoid)
	c.addDirect(b, "delta", dexTInvoke(0x71, logI), dexTReturnVoid)
	res := dexTScan(b.build())
	if res == nil || len(res.Anchors) != 1 || res.MethodsScanned != 5 {
		t.Fatalf("result = %+v", res)
	}
	var names []string
	for _, caller := range res.Anchors[0].Callers {
		names = append(names, caller.Method)
	}
	if !reflect.DeepEqual(names, []string{"alpha", "delta", "gamma"}) {
		t.Errorf("caller methods = %v", names)
	}
}

func TestCodeAnchorsStringWindow(t *testing.T) {
	for _, tc := range []struct {
		nops int
		want bool
	}{{0, true}, {anchorStringWindow - 1, true}, {anchorStringWindow, false}, {40, false}} {
		b := newDexT()
		cipher := b.method("Ljavax/crypto/Cipher;", "getInstance")
		c := b.class("Lcom/example/app/Box;", "")
		c.add(b, "make", dexTConstString(0, b.str("DES")), dexTNops(tc.nops), dexTInvoke(0x71, cipher, 0), dexTReturnVoid)
		res := dexTScan(b.build())
		if res == nil || len(res.Anchors) != 1 {
			t.Fatalf("%d nops: anchors = %+v", tc.nops, res)
		}
		got := len(res.Anchors[0].StringArgs) == 1 && res.Anchors[0].StringArgs[0] == (StringCount{Value: "DES", Count: 1})
		if got != tc.want {
			t.Errorf("%d instructions between the constant and the call: string_args = %+v, want reported = %v",
				tc.nops, res.Anchors[0].StringArgs, tc.want)
		}
	}
}

// A string constant is reported only when it was loaded into the register the
// call passes in the argument position: not the nearest constant, not a
// constant in another register, and never a value that looks like a credential.
func TestCodeAnchorsStringArgRegister(t *testing.T) {
	b := newDexT()
	cipher := b.method("Ljavax/crypto/Cipher;", "getInstance")
	digest := b.method("Ljava/security/MessageDigest;", "getInstance")
	keySpec := b.method("Ljavax/crypto/spec/SecretKeySpec;", "<init>")
	prefs := b.method("Lcom/example/app/Main;", "getSharedPreferences")
	c := b.class("Lcom/example/app/Main;", "")
	c.add(b, "run",
		// Key material is loaded right before the call, into another register.
		dexTConstString(0, b.str("AES/GCM/NoPadding")),
		dexTConstString(2, b.str("0123456789abcdef-key-material")),
		dexTInvoke(0x71, cipher, 0),
		// A parameter name is loaded; the call passes a register no constant wrote.
		dexTConstString(1, b.str("algorithm")),
		dexTInvoke(0x71, digest, 5),
		// SecretKeySpec takes the algorithm last, in both of its forms.
		dexTConstString(6, b.str("AES")),
		dexTInvoke(0x70, keySpec, 3, 4, 6),
		dexTConstString(9, b.str("HmacSHA256")),
		dexTInvokeRange(0x76, keySpec, 5, 5),
		// An instance method takes the name in its second register.
		dexTConstString(1, b.str("AKIAABCDEFGHIJKLMNOP")),
		dexTInvoke(0x6e, prefs, 0, 1, 2),
		dexTConstString(1, b.str("settings")),
		dexTInvoke(0x6e, prefs, 0, 1, 2),
		dexTReturnVoid)
	res := dexTScan(b.build())
	if res == nil {
		t.Fatal("no result")
	}
	got := map[string][]StringCount{}
	for _, a := range res.Anchors {
		got[a.API] = a.StringArgs
	}
	want := map[string][]StringCount{
		"javax.crypto.Cipher.getInstance":              {{Value: "AES/GCM/NoPadding", Count: 1}},
		"java.security.MessageDigest.getInstance":      nil,
		"javax.crypto.spec.SecretKeySpec.<init>":       {{Value: "AES", Count: 1}, {Value: "HmacSHA256", Count: 1}},
		"android.content.Context.getSharedPreferences": {{Value: "settings", Count: 1}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("string_args = %+v, want %+v", got, want)
	}
}

func TestDexInvokeRegister(t *testing.T) {
	list := dexTInvoke(0x6e, 0, 1, 2, 3, 4, 5)
	rng := dexTInvokeRange(0x74, 0, 20, 3)
	cases := []struct {
		name   string
		op     byte
		u0, u2 uint16
		arg    int
		reg    uint16
		ok     bool
	}{
		{"list first", 0x6e, list[0], list[2], 1, 1, true},
		{"list fourth", 0x6e, list[0], list[2], 4, 4, true},
		{"list fifth", 0x6e, list[0], list[2], 5, 5, true},
		{"list last", 0x6e, list[0], list[2], -1, 5, true},
		{"list past the end", 0x6e, list[0], list[2], 6, 0, false},
		{"list none wanted", 0x6e, list[0], list[2], 0, 0, false},
		{"empty list last", 0x71, 0x0071, 0, -1, 0, false},
		{"range second", 0x74, rng[0], rng[2], 2, 21, true},
		{"range last", 0x74, rng[0], rng[2], -1, 22, true},
		{"range past the end", 0x74, rng[0], rng[2], 4, 0, false},
		{"empty range last", 0x74, 0x0074, 20, -1, 0, false},
	}
	for _, tc := range cases {
		reg, ok := dexInvokeRegister(tc.op, tc.u0, tc.u2, tc.arg)
		if ok != tc.ok || (ok && reg != tc.reg) {
			t.Errorf("%s: register = %d, %v, want %d, %v", tc.name, reg, ok, tc.reg, tc.ok)
		}
	}
}

func dexTSample() (*dexTBuilder, []byte) {
	b := newDexT()
	cipher := b.method("Ljavax/crypto/Cipher;", "getInstance")
	logD := b.method("Landroid/util/Log;", "d")
	c := b.class("Lcom/example/app/Sample;", "Sample.java")
	c.addDirect(b, "<init>", dexTInvoke(0x71, logD), dexTReturnVoid)
	c.add(b, "run", dexTConstString(0, b.str("AES")), dexTInvoke(0x71, cipher, 0), dexTReturnVoid)
	return b, b.build()
}

func TestCodeAnchorsRejectsWhatIsNotDex(t *testing.T) {
	_, valid := dexTSample()
	if res := dexTScan(valid); res == nil || len(res.Anchors) != 2 || len(res.DexSkipped) != 0 {
		t.Fatalf("the sample itself is not read: %+v", res)
	}
	patch := func(off int, v uint32) []byte {
		out := bytes.Clone(valid)
		binary.LittleEndian.PutUint32(out[off:], v)
		return out
	}
	cases := []struct {
		name   string
		data   []byte
		reason string
	}{
		{"empty", nil, "not a DEX file"},
		{"text", []byte("https://binary.example.com/api"), "not a DEX file"},
		{"short", valid[:dexHeaderSize-1], "not a DEX file"},
		{"byte order", patch(0x28, 0x78563412), "unsupported byte order"},
		{"cut", valid[:len(valid)-8], "larger than the read limit"},
		{"string table", patch(0x3c, uint32(len(valid))), "table outside the file"},
		{"class table", patch(0x60, 0x0fffffff), "table outside the file"},
		{"method count", patch(0x58, maxAnchorMethodRefs+1), "table outside the file"},
	}
	for _, tc := range cases {
		res := dexTScan(tc.data)
		want := []string{"classes.dex: " + tc.reason}
		if res == nil || res.DexFiles != 0 || !reflect.DeepEqual(res.DexSkipped, want) || len(res.Anchors) != 0 {
			t.Errorf("%s: result = %+v, want skipped %v", tc.name, res, want)
		}
	}
}

// Damaged offsets and sizes inside a file that passes the header check must
// end the walk of the damaged part, never panic.
func TestCodeAnchorsSurvivesDamage(t *testing.T) {
	b, valid := dexTSample()
	classDefs := int(binary.LittleEndian.Uint32(valid[0x64:]))

	damaged := bytes.Clone(valid)
	binary.LittleEndian.PutUint32(damaged[classDefs+24:], uint32(len(valid)+100))
	if res := dexTScan(damaged); res == nil || len(res.Anchors) != 0 || res.ClassesScanned != 1 {
		t.Errorf("class data outside the file: %+v", res)
	}

	damaged = bytes.Clone(valid)
	for _, off := range b.codeOffs {
		binary.LittleEndian.PutUint32(damaged[off+12:], 0x7fffffff)
	}
	if res := dexTScan(damaged); res == nil || len(res.Anchors) != 0 || res.MethodsScanned != 2 {
		t.Errorf("instruction count past the file: %+v", res)
	}

	damaged = bytes.Clone(valid)
	copy(damaged[b.classDataOffs[0]:], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	if res := dexTScan(damaged); res == nil || len(res.Anchors) != 0 {
		t.Errorf("an overlong LEB128 size: %+v", res)
	}

	// Every single-byte change and every truncation of a small file.
	for i := range valid {
		for _, v := range []byte{0x00, 0x7f, 0xff} {
			mutated := bytes.Clone(valid)
			mutated[i] = v
			dexTScan(mutated)
		}
	}
	for n := 0; n <= len(valid); n++ {
		dexTScan(valid[:n])
	}
}

func TestCodeAnchorsBudgetsAndLimits(t *testing.T) {
	_, valid := dexTSample()

	st := newCodeAnchorScan()
	st.work = 2
	st.scan("classes.dex", valid)
	if res := st.result(); res == nil || !res.Truncated {
		t.Errorf("an exhausted work budget is not reported: %+v", res)
	}

	st = newCodeAnchorScan()
	for i := 0; i < maxAnchorDexFiles+3; i++ {
		st.scan(fmt.Sprintf("classes%d.dex", i+2), valid)
	}
	res := st.result()
	if res == nil || !res.Truncated || res.DexFiles != maxAnchorDexFiles {
		t.Errorf("files past the limit: %+v", res)
	}
	if a := res.Anchors[0]; a.CallSites != maxAnchorDexFiles {
		t.Errorf("call sites = %d, want one per scanned file", a.CallSites)
	}

	// More distinct string constants than the pass tracks: the listed ones are
	// the most frequent, then the smallest.
	b := newDexT()
	cipher := b.method("Ljavax/crypto/Cipher;", "getInstance")
	c := b.class("Lcom/example/app/Many;", "")
	var body [][]uint16
	for i := 0; i < maxAnchorStringArgs+5; i++ {
		body = append(body, dexTConstString(0, b.str(fmt.Sprintf("ALG-%02d", i))), dexTInvoke(0x71, cipher, 0))
	}
	body = append(body, dexTConstString(0, b.str("ALG-07")), dexTInvoke(0x71, cipher, 0), dexTReturnVoid)
	c.add(b, "all", body...)
	res = dexTScan(b.build())
	if res == nil || len(res.Anchors) != 1 {
		t.Fatalf("anchors = %+v", res)
	}
	args := res.Anchors[0].StringArgs
	if len(args) != maxAnchorStringArgs || args[0] != (StringCount{Value: "ALG-07", Count: 2}) || args[1].Value != "ALG-00" {
		t.Errorf("string_args = %+v", args)
	}
}

func TestCodeAnchorsInTheDocument(t *testing.T) {
	without := buildZip(t, map[string][]byte{"AndroidManifest.xml": []byte(dexTManifest)})
	s, err := ParseAPK(without)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	raw, _ := json.Marshal(s)
	if s.CodeAnchors != nil || bytes.Contains(raw, []byte("code_anchors")) {
		t.Errorf("a package without classes.dex has code_anchors: %s", raw)
	}

	text := buildZip(t, map[string][]byte{
		"AndroidManifest.xml": []byte(dexTManifest),
		"classes.dex":         []byte("https://binary.example.com/api"),
	})
	s, err = ParseAPK(text)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	want := &CodeAnchors{DexSkipped: []string{"classes.dex: not a DEX file"}, Anchors: []CodeAnchor{}}
	if !reflect.DeepEqual(s.CodeAnchors, want) {
		t.Errorf("code_anchors = %+v", s.CodeAnchors)
	}
	if len(s.Hosts) != 1 || s.Hosts[0].Host != "binary.example.com" {
		t.Errorf("the string scan of the same file changed: hosts = %+v", s.Hosts)
	}

	_, valid := dexTSample()
	apk := buildZip(t, map[string][]byte{"AndroidManifest.xml": []byte(dexTManifest), "classes.dex": valid})
	one, err := ParseAPK(apk)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	two, err := ParseAPK(apk)
	if err != nil {
		t.Fatalf("ParseAPK: %v", err)
	}
	x, _ := json.Marshal(one.CodeAnchors)
	y, _ := json.Marshal(two.CodeAnchors)
	if !bytes.Equal(x, y) {
		t.Errorf("two runs differ:\n%s\n%s", x, y)
	}
	wantJSON := `{"dex_files":1,"classes_scanned":1,"methods_scanned":2,"anchors":[` +
		`{"risk_area":"insecure_logging","api":"android.util.Log.d","call_sites":1,"caller_methods":1,"callers":[{"class":"com.example.app.Sample","method":"\u003cinit\u003e","source_file":"Sample.java","dex":"classes.dex"}]},` +
		`{"risk_area":"weak_crypto","api":"javax.crypto.Cipher.getInstance","call_sites":1,"caller_methods":1,"callers":[{"class":"com.example.app.Sample","method":"run","source_file":"Sample.java","dex":"classes.dex"}],"string_args":[{"value":"AES","count":1}]}]}`
	if string(x) != wantJSON {
		t.Errorf("document = %s", x)
	}
}

func TestDexOpWidthTable(t *testing.T) {
	want := map[byte]uint8{
		0x00: 1, 0x01: 1, 0x02: 2, 0x03: 3, 0x0e: 1, 0x12: 1, 0x13: 2, 0x14: 3, 0x18: 5,
		0x1a: 2, 0x1b: 3, 0x1c: 2, 0x22: 2, 0x24: 3, 0x26: 3, 0x28: 1, 0x29: 2, 0x2a: 3,
		0x2b: 3, 0x2c: 3, 0x32: 2, 0x38: 2, 0x44: 2, 0x52: 2, 0x60: 2, 0x6e: 3, 0x72: 3,
		0x74: 3, 0x78: 3, 0x7b: 1, 0x90: 2, 0xb0: 1, 0xd0: 2, 0xd8: 2, 0xe2: 2,
		0xfa: 4, 0xfb: 4, 0xfc: 3, 0xfd: 3, 0xfe: 2, 0xff: 2,
		// not used by standard DEX files
		0x3e: 0, 0x43: 0, 0x73: 0, 0x79: 0, 0x7a: 0, 0xe3: 0, 0xf9: 0,
	}
	for op, width := range want {
		if dexOpWidth[op] != width {
			t.Errorf("width of opcode 0x%02x = %d, want %d", op, dexOpWidth[op], width)
		}
	}
	defined := 0
	for _, w := range dexOpWidth {
		if w != 0 {
			defined++
		}
	}
	if defined != 224 {
		t.Errorf("%d opcodes have a width, want 224", defined)
	}
}

func TestRiskyAPITable(t *testing.T) {
	areas := map[string]bool{"insecure_logging": true, "insecure_storage": true, "weak_crypto": true, "webview": true}
	seen := map[string]bool{}
	for _, api := range riskyAPIs {
		if !areas[api.area] {
			t.Errorf("%s->%s: risk area %q is not one of the seeded android_apk areas", api.class, api.method, api.area)
		}
		key := api.class + "->" + api.method
		if seen[key] {
			t.Errorf("%s is listed twice", key)
		}
		seen[key] = true
		if len(api.class) < 3 || api.class[0] != 'L' || api.class[len(api.class)-1] != ';' {
			t.Errorf("%s: class is not a type descriptor", key)
		}
	}
	if len(riskyAPIs) > 1<<15-1 {
		t.Error("the table no longer fits the per-file index type")
	}
}
