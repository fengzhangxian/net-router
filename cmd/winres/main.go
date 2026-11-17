// Winres writes the Windows resources of Net Router into the main package as a
// COFF object: the application icon, version information and a manifest that
// requests administrator rights at every start.
//
// MyGo generates those resources itself, but its manifest declares no execution
// level, so the executable inherits the token of whoever started it. MyGo
// leaves the resources to the app when the main package already holds a .syso
// of its own (mygo build: windowsResources), which is how this manifest reaches
// the linked executable.
//
// The resource layout and the icon/version encoding follow MyGo's own writer
// (cmd/mygo/winres.go and cmd/mygo/icon.go, MIT, see THIRD_PARTY_NOTICES.md);
// the executable name, dimensions and strings stay identical to what MyGo
// produces so the file properties do not change apart from the manifest.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	rtIcon      = 3
	rtGroupIcon = 14
	rtVersion   = 16
	rtManifest  = 24
)

// langZhCN is the language of the resources: the product strings are Chinese.
const langZhCN = 0x0804

// windowsIconSizes are the sizes of Windows icons, in pixels.
var windowsIconSizes = []int{16, 24, 32, 48, 64, 128, 256}

type config struct {
	Name       string `json:"name"`
	Identifier string `json:"identifier"`
	Version    string `json:"version"`
	Icon       string `json:"icon"`
	Windows    struct {
		DisplayName string `json:"displayName"`
	} `json:"windows"`
}

func main() {
	out := flag.String("out", "", "output .syso path (default: cmd/net-router/rsrc_windows_<arch>.syso)")
	arch := flag.String("arch", "amd64", "target architecture: amd64, arm64 or 386")
	flag.Parse()

	root, err := moduleRoot()
	if err != nil {
		fail(err)
	}
	raw, err := os.ReadFile(filepath.Join(root, "mygo.json"))
	if err != nil {
		fail(err)
	}
	var cfg config
	if err = json.Unmarshal(raw, &cfg); err != nil {
		fail(fmt.Errorf("mygo.json: %w", err))
	}
	target := *out
	if target == "" {
		target = filepath.Join(root, "cmd", "net-router", "rsrc_windows_"+*arch+".syso")
	}
	object, err := build(cfg, filepath.Join(root, filepath.FromSlash(cfg.Icon)), *arch)
	if err != nil {
		fail(err)
	}
	if err = os.WriteFile(target, object, 0o644); err != nil {
		fail(err)
	}
	fmt.Printf("wrote %s (%d bytes)\n", target, len(object))
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "winres:", err)
	os.Exit(1)
}

// moduleRoot is the nearest directory above the working directory that holds
// mygo.json, so the tool runs the same from the repository root and from the
// package it generates for.
func moduleRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, statErr := os.Stat(filepath.Join(dir, "mygo.json")); statErr == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("mygo.json not found above %s", dir)
		}
		dir = parent
	}
}

func build(cfg config, iconPath, goarch string) ([]byte, error) {
	arch, ok := map[string]struct{ machine, relocation uint16 }{
		"amd64": {0x8664, 0x0003}, // IMAGE_REL_AMD64_ADDR32NB
		"arm64": {0xAA64, 0x0002}, // IMAGE_REL_ARM64_ADDR32NB
		"386":   {0x014C, 0x0007}, // IMAGE_REL_I386_DIR32NB
	}[goarch]
	if !ok {
		return nil, fmt.Errorf("no Windows resources for %s", goarch)
	}
	res := map[uint16]map[uint16][]byte{
		rtVersion:  {1: versionInfo(cfg)},
		rtManifest: {1: []byte(manifest(cfg))},
	}
	if iconPath != "" {
		src, err := os.ReadFile(iconPath)
		if err != nil {
			return nil, err
		}
		images, err := iconImages(src)
		if err != nil {
			return nil, fmt.Errorf("icon: %w", err)
		}
		res[rtIcon] = map[uint16][]byte{}
		var group bytes.Buffer
		_ = binary.Write(&group, binary.LittleEndian, [3]uint16{0, 1, uint16(len(images))})
		for i, img := range images {
			id := uint16(i + 1)
			res[rtIcon][id] = img
			dim := byte(windowsIconSizes[i])
			if windowsIconSizes[i] >= 256 {
				dim = 0
			}
			group.Write([]byte{dim, dim, 0, 0})
			_ = binary.Write(&group, binary.LittleEndian, [2]uint16{1, 32})
			_ = binary.Write(&group, binary.LittleEndian, uint32(len(img)))
			_ = binary.Write(&group, binary.LittleEndian, id)
		}
		res[rtGroupIcon] = map[uint16][]byte{1: group.Bytes()}
	}
	return syso(res, arch.machine, arch.relocation), nil
}

// syso encodes the resources as a COFF object with one .rsrc section. Three
// levels of directories (type, id, language) point at data entries, whose
// addresses are relative and therefore relocated by the linker.
func syso(res map[uint16]map[uint16][]byte, machine, relocation uint16) []byte {
	types := sortedKeys(res)
	dirSize := func(n int) int { return 16 + 8*n }
	size := dirSize(len(types))
	for _, t := range types {
		size += dirSize(len(res[t])) + len(res[t])*dirSize(1)
	}
	entriesAt := size
	count := 0
	for _, t := range types {
		count += len(res[t])
	}
	dataAt := entriesAt + 16*count

	raw := make([]byte, dataAt)
	le := binary.LittleEndian
	dir := func(at, n int) {
		le.PutUint16(raw[at+14:], uint16(n)) // NumberOfIdEntries
	}
	var relocs []uint32
	var data bytes.Buffer
	dir(0, len(types))
	next := dirSize(len(types))
	entry := entriesAt
	for i, t := range types {
		le.PutUint32(raw[16+8*i:], uint32(t))
		le.PutUint32(raw[16+8*i+4:], uint32(next)|0x80000000)
		ids := sortedKeys(res[t])
		idDir := next
		dir(idDir, len(ids))
		next += dirSize(len(ids))
		for j, id := range ids {
			le.PutUint32(raw[idDir+16+8*j:], uint32(id))
			le.PutUint32(raw[idDir+16+8*j+4:], uint32(next)|0x80000000)
			dir(next, 1)
			le.PutUint32(raw[next+16:], uint32(langZhCN))
			le.PutUint32(raw[next+20:], uint32(entry))
			next += dirSize(1)

			for data.Len()%8 != 0 {
				data.WriteByte(0)
			}
			le.PutUint32(raw[entry:], uint32(dataAt+data.Len())) // OffsetToData
			le.PutUint32(raw[entry+4:], uint32(len(res[t][id])))
			relocs = append(relocs, uint32(entry))
			entry += 16
			data.Write(res[t][id])
		}
	}
	raw = append(raw, data.Bytes()...)
	for len(raw)%4 != 0 {
		raw = append(raw, 0)
	}

	var out bytes.Buffer
	const headerSize, sectionHeaderSize = 20, 40
	rawAt := headerSize + sectionHeaderSize
	relocAt := rawAt + len(raw)
	symbolsAt := relocAt + 10*len(relocs)
	_ = binary.Write(&out, le, struct {
		Machine, Sections                   uint16
		Time, Symbols, SymbolCount          uint32
		OptionalHeaderSize, Characteristics uint16
	}{machine, 1, 0, uint32(symbolsAt), 1, 0, 0})
	_ = binary.Write(&out, le, struct {
		Name                                        [8]byte
		VirtualSize, VirtualAddress, RawSize, RawAt uint32
		RelocAt, LineNumbersAt                      uint32
		Relocs, LineNumbers                         uint16
		Characteristics                             uint32
	}{[8]byte{'.', 'r', 's', 'r', 'c'}, 0, 0, uint32(len(raw)), uint32(rawAt), uint32(relocAt), 0, uint16(len(relocs)), 0, 0x40000040})
	out.Write(raw)
	for _, r := range relocs {
		_ = binary.Write(&out, le, r)         // VirtualAddress
		_ = binary.Write(&out, le, uint32(0)) // symbol 0: the section
		_ = binary.Write(&out, le, relocation)
	}
	// The section symbol, then an empty string table.
	out.Write([]byte{'.', 'r', 's', 'r', 'c', 0, 0, 0})
	_ = binary.Write(&out, le, uint32(0)) // Value
	_ = binary.Write(&out, le, uint16(1)) // SectionNumber
	_ = binary.Write(&out, le, uint16(0)) // Type
	out.Write([]byte{3, 0})               // IMAGE_SYM_CLASS_STATIC, no aux symbols
	_ = binary.Write(&out, le, uint32(4))
	return out.Bytes()
}

func sortedKeys[V any](m map[uint16]V) []uint16 {
	keys := make([]uint16, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// windowsVersion turns a version such as "1.2.3" into four numbers.
func windowsVersion(v string) [4]uint16 {
	var out [4]uint16
	v, _, _ = strings.Cut(v, "-")
	for i, part := range strings.SplitN(v, ".", 4) {
		n, _ := strconv.Atoi(part)
		out[i] = uint16(n)
	}
	return out
}

// executableName is the name MyGo gives the executable: the app name made a
// file name.
func executableName(cfg config) string {
	name := strings.Map(func(r rune) rune {
		if r < ' ' || strings.ContainsRune(`/\:*?"<>|`, r) {
			return '-'
		}
		return r
	}, strings.TrimSpace(cfg.Name))
	if name == "" {
		return "app"
	}
	return name
}

// windowsName is the name Windows shows the app by.
func windowsName(cfg config) string {
	if n := strings.TrimSpace(cfg.Windows.DisplayName); n != "" {
		return n
	}
	return cfg.Name
}

// manifest is MyGo's manifest plus the execution level: every start asks for
// administrator rights, because the app changes routes, adapter metrics, the
// system resolver and scheduled tasks. Keeping MyGo's entries means the DPI,
// common-control and code-page behavior of the build does not change.
func manifest(cfg config) string {
	v := windowsVersion(cfg.Version)
	name := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' {
			return r
		}
		return -1
	}, cfg.Identifier)
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="%s" version="%d.%d.%d.%d" processorArchitecture="*"/>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
      <activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>
    </windowsSettings>
  </application>
</assembly>
`, name, v[0], v[1], v[2], v[3])
}

// versionInfo encodes a VS_VERSIONINFO resource in the app's language, so the
// file properties shown by Windows carry the product name and version.
func versionInfo(cfg config) []byte {
	v := windowsVersion(cfg.Version)
	fixed := make([]byte, 52)
	le := binary.LittleEndian
	le.PutUint32(fixed[0:], 0xFEEF04BD)                    // dwSignature
	le.PutUint32(fixed[4:], 0x00010000)                    // dwStrucVersion
	le.PutUint32(fixed[8:], uint32(v[0])<<16|uint32(v[1])) // dwFileVersionMS
	le.PutUint32(fixed[12:], uint32(v[2])<<16|uint32(v[3]))
	copy(fixed[16:24], fixed[8:16])      // dwProductVersion
	le.PutUint32(fixed[24:], 0x3F)       // dwFileFlagsMask
	le.PutUint32(fixed[32:], 0x00040004) // dwFileOS: VOS_NT_WINDOWS32
	le.PutUint32(fixed[36:], 1)          // dwFileType: VFT_APP

	exe := executableName(cfg) + ".exe"
	product := windowsName(cfg)
	var table []verNode
	for _, s := range [][2]string{
		{"FileDescription", product},
		{"FileVersion", cfg.Version},
		{"InternalName", exe},
		{"OriginalFilename", exe},
		{"ProductName", product},
		{"ProductVersion", cfg.Version},
		{"MyGoIdentifier", cfg.Identifier},
	} {
		if s[1] == "" {
			continue
		}
		text := utf16.Encode([]rune(s[1] + "\x00"))
		value := make([]byte, 2*len(text))
		for i, u := range text {
			le.PutUint16(value[2*i:], u)
		}
		table = append(table, verNode{key: s[0], text: true, value: value, valueLen: len(text)})
	}
	translation := []byte{byte(langZhCN & 0xFF), byte(langZhCN >> 8), 0xB0, 0x04}
	root := verNode{key: "VS_VERSION_INFO", value: fixed, valueLen: len(fixed), children: []verNode{
		{key: "StringFileInfo", text: true, children: []verNode{
			{key: fmt.Sprintf("%04x%04x", langZhCN, 1200), text: true, children: table},
		}},
		{key: "VarFileInfo", text: true, children: []verNode{{key: "Translation", value: translation, valueLen: len(translation)}}},
	}}
	return root.encode()
}

// verNode is a node of a version resource: a length, the length of its
// value, its type, a UTF-16 key, the value and child nodes, each aligned
// on 32 bits.
type verNode struct {
	key      string
	text     bool
	value    []byte
	valueLen int // in bytes for binary values, in characters for text
	children []verNode
}

func (n verNode) encode() []byte {
	b := make([]byte, 6)
	for _, u := range utf16.Encode([]rune(n.key + "\x00")) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	pad := func() {
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
	}
	pad()
	b = append(b, n.value...)
	for _, child := range n.children {
		pad()
		b = append(b, child.encode()...)
	}
	binary.LittleEndian.PutUint16(b[0:], uint16(len(b)))
	binary.LittleEndian.PutUint16(b[2:], uint16(n.valueLen))
	if n.text {
		binary.LittleEndian.PutUint16(b[4:], 1)
	}
	return b
}

// iconImages renders src at each of the windowsIconSizes as PNG.
func iconImages(src []byte) ([][]byte, error) {
	img, err := png.Decode(bytes.NewReader(src))
	if err != nil {
		return nil, err
	}
	images := make([][]byte, len(windowsIconSizes))
	for i, s := range windowsIconSizes {
		var p bytes.Buffer
		if err := png.Encode(&p, resize(img, s)); err != nil {
			return nil, err
		}
		images[i] = p.Bytes()
	}
	return images, nil
}

// resize scales img to a size x size square: area averaging when shrinking,
// bilinear sampling when enlarging.
func resize(img image.Image, size int) *image.NRGBA {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	dst := image.NewNRGBA(image.Rect(0, 0, size, size))
	if w == 0 || h == 0 {
		return dst
	}
	sx, sy := float64(w)/float64(size), float64(h)/float64(size)
	at := func(x, y int) (float64, float64, float64, float64) {
		c := color.NRGBAModel.Convert(img.At(b.Min.X+min(max(x, 0), w-1), b.Min.Y+min(max(y, 0), h-1))).(color.NRGBA)
		a := float64(c.A)
		// Premultiply so transparent pixels do not darken edges.
		return float64(c.R) * a, float64(c.G) * a, float64(c.B) * a, a
	}
	for y := range size {
		for x := range size {
			var r, g, bl, a, n float64
			if sx >= 1 {
				x0, x1 := int(float64(x)*sx), max(int(float64(x+1)*sx), int(float64(x)*sx)+1)
				y0, y1 := int(float64(y)*sy), max(int(float64(y+1)*sy), int(float64(y)*sy)+1)
				for yy := y0; yy < y1; yy++ {
					for xx := x0; xx < x1; xx++ {
						cr, cg, cb, ca := at(xx, yy)
						r, g, bl, a, n = r+cr, g+cg, bl+cb, a+ca, n+1
					}
				}
			} else {
				fx, fy := (float64(x)+0.5)*sx-0.5, (float64(y)+0.5)*sy-0.5
				x0, y0 := int(fx), int(fy)
				dx, dy := fx-float64(x0), fy-float64(y0)
				for _, s := range [4]struct {
					x, y int
					wt   float64
				}{{x0, y0, (1 - dx) * (1 - dy)}, {x0 + 1, y0, dx * (1 - dy)}, {x0, y0 + 1, (1 - dx) * dy}, {x0 + 1, y0 + 1, dx * dy}} {
					cr, cg, cb, ca := at(s.x, s.y)
					r, g, bl, a, n = r+cr*s.wt, g+cg*s.wt, bl+cb*s.wt, a+ca*s.wt, n+s.wt
				}
			}
			if a == 0 {
				continue
			}
			dst.SetNRGBA(x, y, color.NRGBA{R: uint8(r/a + 0.5), G: uint8(g/a + 0.5), B: uint8(bl/a + 0.5), A: uint8(a/n + 0.5)})
		}
	}
	return dst
}
