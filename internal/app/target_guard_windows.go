package app

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

func defaultTargetGuardOperator() targetGuardOperator {
	return windowsTargetGuardOperator{}
}

func isNativeTargetGuardOperator(op targetGuardOperator) bool {
	_, ok := op.(windowsTargetGuardOperator)
	return ok
}

// Native WFP ABI definitions are deliberately local: wireguard/windows exposes
// a global dynamic tunnel kill switch, not per-rule persistent filters.
// The ABI below is for Windows amd64/arm64; reject 32-bit before any native call.
type tgDisplay struct{ Name, Description *uint16 }
type tgBlob struct {
	Size uint32
	Data *byte
}
type tgValue struct {
	Type  uint32
	Value unsafe.Pointer
}
type tgCondition struct {
	Field windows.GUID
	Match uint32
	Value tgValue
}
type tgAction struct {
	Type       uint32
	FilterType windows.GUID
}
type tgFilter struct {
	Key             windows.GUID
	Display         tgDisplay
	Flags           uint32
	Provider        *windows.GUID
	Data            tgBlob
	Layer, Sublayer windows.GUID
	Weight          tgValue
	Count           uint32
	Conditions      *tgCondition
	Action          tgAction
	_               [4]byte
	Context         windows.GUID
	Reserved        *windows.GUID
	ID              uint64
	EffectiveWeight tgValue
}
type tgProvider struct {
	Key     windows.GUID
	Display tgDisplay
	Flags   uint32
	Data    tgBlob
	Service *uint16
}
type tgSublayer struct {
	Key      windows.GUID
	Display  tgDisplay
	Flags    uint32
	Provider *windows.GUID
	Data     tgBlob
	Weight   uint16
}
type tgV4Mask struct{ Address, Mask uint32 }

// tgFilterEnumTemplate matches FWPM_FILTER_ENUM_TEMPLATE0 on 64-bit Windows
// (72 bytes). Filtering by ProviderKey + LayerKey lets BFE scan only our
// filters instead of enumerating thousands of system Windows Firewall filters.
type tgFilterEnumTemplate struct {
	ProviderKey             *windows.GUID
	LayerKey                windows.GUID
	EnumType                uint32
	Flags                   uint32
	ProviderContextTemplate uintptr
	NumFilterConditions     uint32
	FilterCondition         *tgCondition
	ActionMask              uint32
	CalloutKey              *windows.GUID
}

// FWP_MATCH_NOT_EQUAL is 10 (EQUAL is 0). This distinction is what turns an
// interface condition into an exemption instead of a target-only block.
const (
	tgMatchNotEqual        = 10
	tgValueTypeUint64      = 4
	tgValueTypeV4Mask      = 0x100
	tgActionBlock          = 0x1001 // FWP_ACTION_BLOCK | FWP_ACTION_FLAG_TERMINATING
	tgFilterPersistent     = 1      // FWPM_FILTER_FLAG_PERSISTENT
	tgErrIncompatibleLayer = 0x80320014
)

var (
	tgProviderKey    = tgGUID("{ad9f4794-c1c0-4d14-b37f-942cc2a79d42}")
	tgSublayerKey    = tgGUID("{e91a7c3a-73e1-498e-929d-54314ccfd376}")
	tgOutboundV4     = tgGUID("{1e5c9fae-8a84-4135-a331-950b54229ecd}")
	tgRemoteAddress  = tgGUID("{b235ae9a-1d64-49b8-a44c-5ff3d9095045}")
	tgLocalInterface = tgGUID("{4cd62a49-59c3-4969-b7f3-bda5d32890a4}")
	tgDLL            = windows.NewLazySystemDLL("fwpuclnt.dll")
)

func tgGUID(s string) windows.GUID {
	g, err := windows.GUIDFromString(s)
	if err != nil {
		panic(err)
	}
	return g
}

var (
	tgProcsMu sync.RWMutex
	tgProcs   = map[string]*windows.LazyProc{}
)

func tgProc(name string) *windows.LazyProc {
	tgProcsMu.RLock()
	p := tgProcs[name]
	tgProcsMu.RUnlock()
	if p != nil {
		return p
	}
	tgProcsMu.Lock()
	defer tgProcsMu.Unlock()
	if p = tgProcs[name]; p == nil {
		p = tgDLL.NewProc(name)
		tgProcs[name] = p
	}
	return p
}

//go:uintptrescapes
func tgCall(name string, args ...uintptr) error {
	proc := tgProc(name)
	if err := proc.Find(); err != nil {
		return err
	}
	code, _, _ := proc.Call(args...)
	if code != 0 {
		return fmt.Errorf("%s: %w", name, windows.Errno(code))
	}
	return nil
}

//go:uintptrescapes
func tgCallVoid(name string, args ...uintptr) {
	proc := tgProc(name)
	if proc.Find() != nil {
		return
	}
	_, _, _ = proc.Call(args...)
}
func tgIsContractViolation(err error) bool {
	// FWP_E_INCOMPATIBLE_* / type mismatch / missing right: never a benign race.
	return errors.Is(err, windows.Errno(0x8032001c)) || errors.Is(err, windows.Errno(0x8032001d)) || errors.Is(err, windows.Errno(0x8032000b))
}
func tgIsExists(err error) bool { return errors.Is(err, windows.Errno(0x80320009)) }
func tgIsMissing(err error) bool {
	// FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, FWP_E_NOT_FOUND.
	return errors.Is(err, windows.Errno(0x80320005)) || errors.Is(err, windows.Errno(0x80320007)) || errors.Is(err, windows.Errno(0x80320008))
}
func tgOpen() (uintptr, error) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		return 0, errors.New("target guard requires 64-bit Windows")
	}
	var h uintptr
	// Non-dynamic session: persistent objects survive handle close and crashes.
	err := tgCall("FwpmEngineOpen0", 0, 10, 0, 0, uintptr(unsafe.Pointer(&h)))
	return h, err
}

// targetGuardNative isolates the DLL boundary so transaction ordering and
// rollback can be tested without touching the live filtering engine.
type targetGuardNative interface {
	Open() (uintptr, error)
	Close(uintptr) error
	List(uintptr) ([]tgEntry, error)
	Begin(uintptr) error
	Commit(uintptr) error
	Abort(uintptr) error
	DeleteFilter(uintptr, windows.GUID) error
	AddProvider(uintptr, string) error
	AddSublayer(uintptr, string) error
	AddFilter(uintptr, targetGuardFilter) error
	DeleteSublayer(uintptr) error
	DeleteProvider(uintptr) error
}

type windowsTargetGuardOperator struct{ Native targetGuardNative }

func (o windowsTargetGuardOperator) api() targetGuardNative {
	if o.Native != nil {
		return o.Native
	}
	return dllTargetGuardAPI{}
}
func (o windowsTargetGuardOperator) Snapshot() ([]targetGuardFilter, error) {
	api := o.api()
	h, err := api.Open()
	if err != nil {
		return nil, err
	}
	defer api.Close(h)
	entries, err := api.List(h)
	if err != nil {
		return nil, err
	}
	out := make([]targetGuardFilter, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Spec)
	}
	return normalizeTargetGuardFilters(out)
}

type tgEntry struct {
	Key  windows.GUID
	Spec targetGuardFilter
}

// dedupeTargetGuardEntries collapses repeated enumeration rows. Duplicate keys
// would otherwise be deleted twice and report a spurious NOT_FOUND.
func dedupeTargetGuardEntries(entries []tgEntry) []tgEntry {
	seen := make(map[windows.GUID]bool, len(entries))
	out := make([]tgEntry, 0, len(entries))
	for _, e := range entries {
		if !seen[e.Key] {
			seen[e.Key] = true
			out = append(out, e)
		}
	}
	return out
}

func tgList(h uintptr) ([]tgEntry, error) {
	var enum uintptr
	tmpl := tgFilterEnumTemplate{
		ProviderKey: &tgProviderKey,
		LayerKey:    tgOutboundV4,
		EnumType:    0, // FWP_FILTER_ENUM_FULLY_CONTAINED
		ActionMask:  0xffffffff,
	}
	err := tgCall("FwpmFilterCreateEnumHandle0", h, uintptr(unsafe.Pointer(&tmpl)), uintptr(unsafe.Pointer(&enum)))
	runtime.KeepAlive(tmpl)
	if err != nil {
		// Fall back to unfiltered enumeration if the OS rejects the template.
		if err = tgCall("FwpmFilterCreateEnumHandle0", h, 0, uintptr(unsafe.Pointer(&enum))); err != nil {
			return nil, err
		}
	}
	defer tgCall("FwpmFilterDestroyEnumHandle0", h, enum)
	var result []tgEntry
	for {
		var entries **tgFilter
		var count uint32
		if err := tgCall("FwpmFilterEnum0", h, enum, 128, uintptr(unsafe.Pointer(&entries)), uintptr(unsafe.Pointer(&count))); err != nil {
			return nil, err
		}
		var decodeErr error
		if count != 0 && entries == nil {
			return nil, errors.New("WFP returned nil filter entries")
		}
		for _, f := range unsafe.Slice(entries, int(count)) {
			if f == nil || f.Provider == nil || *f.Provider != tgProviderKey || f.Sublayer != tgSublayerKey {
				continue
			}
			if f.Data.Size == 0 || f.Data.Size > 4096 || f.Data.Data == nil {
				decodeErr = errors.New("owned target guard metadata is invalid")
				break
			}
			var spec targetGuardFilter
			if err := json.Unmarshal(unsafe.Slice(f.Data.Data, int(f.Data.Size)), &spec); err != nil {
				decodeErr = err
				break
			}
			if _, err := normalizeTargetGuardFilters([]targetGuardFilter{spec}); err != nil {
				decodeErr = err
				break
			}
			if f.Key != tgFilterKey(spec) {
				decodeErr = errors.New("owned target guard identity mismatch")
				break
			}
			result = append(result, tgEntry{f.Key, spec})
		}
		if entries != nil {
			tgCallVoid("FwpmFreeMemory0", uintptr(unsafe.Pointer(&entries)))
		}
		if decodeErr != nil {
			return nil, decodeErr
		}
		if count < 128 {
			break
		}
	}
	return dedupeTargetGuardEntries(result), nil
}

type dllTargetGuardAPI struct{}

func (dllTargetGuardAPI) Open() (uintptr, error)            { return tgOpen() }
func (dllTargetGuardAPI) Close(h uintptr) error             { return tgCall("FwpmEngineClose0", h) }
func (dllTargetGuardAPI) List(h uintptr) ([]tgEntry, error) { return tgList(h) }
func (dllTargetGuardAPI) Begin(h uintptr) error             { return tgCall("FwpmTransactionBegin0", h, 0) }
func (dllTargetGuardAPI) Commit(h uintptr) error            { return tgCall("FwpmTransactionCommit0", h) }
func (dllTargetGuardAPI) Abort(h uintptr) error             { return tgCall("FwpmTransactionAbort0", h) }
func (dllTargetGuardAPI) DeleteFilter(h uintptr, key windows.GUID) error {
	return tgCall("FwpmFilterDeleteByKey0", h, uintptr(unsafe.Pointer(&key)))
}
func (dllTargetGuardAPI) DeleteSublayer(h uintptr) error {
	return tgCall("FwpmSubLayerDeleteByKey0", h, uintptr(unsafe.Pointer(&tgSublayerKey)))
}
func (dllTargetGuardAPI) DeleteProvider(h uintptr) error {
	return tgCall("FwpmProviderDeleteByKey0", h, uintptr(unsafe.Pointer(&tgProviderKey)))
}
func (dllTargetGuardAPI) AddProvider(h uintptr, name string) error {
	namePtr, _ := windows.UTF16PtrFromString(name)
	provider := tgProvider{Key: tgProviderKey, Display: tgDisplay{Name: namePtr}, Flags: 1}
	err := tgCall("FwpmProviderAdd0", h, uintptr(unsafe.Pointer(&provider)), 0)
	runtime.KeepAlive(provider)
	runtime.KeepAlive(namePtr)
	if tgIsExists(err) {
		return nil
	}
	return err
}
func (dllTargetGuardAPI) AddSublayer(h uintptr, name string) error {
	namePtr, _ := windows.UTF16PtrFromString(name)
	sublayer := tgSublayer{Key: tgSublayerKey, Display: tgDisplay{Name: namePtr}, Flags: 1, Provider: &tgProviderKey, Weight: 0xffff}
	err := tgCall("FwpmSubLayerAdd0", h, uintptr(unsafe.Pointer(&sublayer)), 0)
	runtime.KeepAlive(sublayer)
	runtime.KeepAlive(namePtr)
	if tgIsExists(err) {
		return nil
	}
	return err
}
func (dllTargetGuardAPI) AddFilter(h uintptr, f targetGuardFilter) error { return tgAdd(h, f) }

func (o windowsTargetGuardOperator) Replace(plan []targetGuardFilter) (err error) {
	// 保护集变化时先失效缓存；成功提交后立即写入新快照，避免下一次快速路径查询
	// 再次触发枚举。
	cacheUpdated := false
	defer func() {
		if !cacheUpdated {
			invalidateTargetGuardSnapshot()
		}
	}()
	// The production operator rewrites the shared provider/sublayer, which every
	// data directory sees. Fakes used by tests bypass this check so they can
	// exercise the replace flow without owning the real machine resources.
	if o.Native == nil {
		if err := requireNetworkResourceWriter(); err != nil {
			return err
		}
	}
	plan, err = normalizeTargetGuardFilters(plan)
	if err != nil {
		return err
	}
	api := o.api()
	h, err := api.Open()
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := api.Close(h); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close target guard engine: %w", closeErr))
		}
	}()
	if err = api.Begin(h); err != nil {
		return err
	}
	committed, aborted := false, false
	defer func() {
		if committed || aborted {
			return
		}
		aborted = true
		if abortErr := api.Abort(h); abortErr != nil {
			err = errors.Join(err, fmt.Errorf("abort target guard transaction: %w", abortErr))
		}
	}()
	existing, err := api.List(h)
	if err != nil {
		return err
	}
	if len(plan) == 0 {
		for _, e := range existing {
			if err = api.DeleteFilter(h, e.Key); err != nil {
				return err
			}
		}
		if err = api.DeleteSublayer(h); err != nil && !tgIsMissing(err) {
			return err
		}
		if err = api.DeleteProvider(h); err != nil && !tgIsMissing(err) {
			return err
		}
	} else {
		desiredKeys := make(map[windows.GUID]bool, len(plan))
		for _, f := range plan {
			desiredKeys[tgFilterKey(f)] = true
		}
		existingKeys := make(map[windows.GUID]bool, len(existing))
		changed := false
		for _, e := range existing {
			existingKeys[e.Key] = true
			if !desiredKeys[e.Key] {
				changed = true
				if err = api.DeleteFilter(h, e.Key); err != nil {
					return err
				}
			}
		}
		toAdd := make([]targetGuardFilter, 0, len(plan))
		for _, f := range plan {
			if !existingKeys[tgFilterKey(f)] {
				toAdd = append(toAdd, f)
			}
		}
		if len(toAdd) > 0 {
			changed = true
			const name = "Net Router target guard v1"
			if err = api.AddProvider(h, name); err != nil {
				return err
			}
			if err = api.AddSublayer(h, name); err != nil {
				return err
			}
			for _, f := range toAdd {
				if err = api.AddFilter(h, f); err != nil {
					return err
				}
			}
		}
		if !changed {
			if err = api.Commit(h); err != nil {
				return err
			}
			committed = true
			if o.Native == nil {
				setTargetGuardSnapshotCache(plan)
				cacheUpdated = true
			}
			return nil
		}
	}
	// Commit 开始前先失效一次：阻止并发快速路径在提交瞬间读到旧缓存；
	// 提交完成后直接写入已提交的新集合，消除紧随其后的冷枚举。
	invalidateTargetGuardSnapshot()
	if err = api.Commit(h); err != nil {
		return err
	}
	committed = true
	if o.Native == nil {
		setTargetGuardSnapshotCache(plan)
		cacheUpdated = true
	}
	return nil
}
func tgFilterKey(f targetGuardFilter) windows.GUID {
	raw, _ := json.Marshal(f)
	hash := sha256.Sum256(append([]byte("net-router/target-guard/v1/"), raw...))
	return windows.GUID{Data1: binary.BigEndian.Uint32(hash[:4]), Data2: binary.BigEndian.Uint16(hash[4:6]), Data3: binary.BigEndian.Uint16(hash[6:8]), Data4: [8]byte(hash[8:16])}
}

// tgNativeFilter owns every pointer reachable from Filter until FwpmFilterAdd0
// returns. Keeping pointers typed (including the union) prevents GC loss.
type tgNativeFilter struct {
	Filter     tgFilter
	Conditions []tgCondition
	Mask       tgV4Mask
	LUID       uint64
	Metadata   []byte
	Name       *uint16
}

func tgBuild(f targetGuardFilter) *tgNativeFilter {
	n := &tgNativeFilter{LUID: f.AllowedLUID}
	n.Metadata, _ = json.Marshal(f)
	n.Name, _ = windows.UTF16PtrFromString("Net Router target guard: " + f.RuleID)
	ip := f.Prefix.Masked().Addr().As4()
	// Addresses are big-endian on the wire; WFP expects host-order UINT32 masks.
	n.Mask = tgV4Mask{binary.BigEndian.Uint32(ip[:]), uint32(0xffffffff) << (32 - f.Prefix.Bits())}
	n.Conditions = []tgCondition{{Field: tgRemoteAddress, Match: 0, Value: tgValue{Type: tgValueTypeV4Mask, Value: unsafe.Pointer(&n.Mask)}}}
	if f.AllowedLUID != 0 {
		// FWP_MATCH_NOT_EQUAL: block this prefix on every interface EXCEPT the
		// allowed one. A plain EQUAL condition would block the target instead.
		n.Conditions = append(n.Conditions, tgCondition{Field: tgLocalInterface, Match: tgMatchNotEqual, Value: tgValue{Type: tgValueTypeUint64, Value: unsafe.Pointer(&n.LUID)}})
	}
	n.Filter = tgFilter{Key: tgFilterKey(f), Display: tgDisplay{Name: n.Name}, Flags: tgFilterPersistent, Provider: &tgProviderKey, Data: tgBlob{uint32(len(n.Metadata)), &n.Metadata[0]}, Layer: tgOutboundV4, Sublayer: tgSublayerKey, Count: uint32(len(n.Conditions)), Conditions: &n.Conditions[0], Action: tgAction{Type: tgActionBlock}}
	return n
}
func tgAdd(h uintptr, f targetGuardFilter) error {
	n := tgBuild(f)
	err := tgCall("FwpmFilterAdd0", h, uintptr(unsafe.Pointer(&n.Filter)), 0, 0)
	runtime.KeepAlive(n)
	if err != nil && errors.Is(err, windows.Errno(tgErrIncompatibleLayer)) {
		return fmt.Errorf("target guard filter rejected by WFP layer (FWP_E_INCOMPATIBLE_LAYER): switch guard layer from OUTBOUND_IPPACKET_V4 to ALE_AUTH_CONNECT_V4: %w", err)
	}
	return err
}
