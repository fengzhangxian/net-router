package app

import (
	"encoding/json"
	"errors"
	"net-router/internal/network"
	"net-router/internal/storage"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultEgressDraftName    = "default-egress-draft.json"
	defaultEgressDraftVersion = 1
)

type defaultEgressDraftFile struct {
	Version   int                `json:"Version"`
	UpdatedAt string             `json:"UpdatedAt"`
	Base      []EgressPreference `json:"Base"`
	Working   []EgressPreference `json:"Working"`
}

// DefaultEgressEditor is the draft state for the default-egress order. It
// mirrors the rule draft lifecycle: the applied order is the base, edits are
// kept in a separate draft file, and only a successful network apply commits
// them. Reordering never touches the machine network.
//
// The zero value is not usable; create it with OpenDefaultEgressEditor. The
// App owns one instance (UI thread only).
type DefaultEgressEditor struct {
	Root      string
	Base      []EgressPreference
	Working   []EgressPreference
	Dirty     bool
	UpdatedAt string
}

func defaultEgressDraftPath(root string) string {
	return filepath.Join(root, defaultEgressDraftName)
}

// OpenDefaultEgressEditor loads a pending draft when it still matches the
// applied order. A draft written against an older applied base is discarded so
// stale ordering can never be applied silently.
func OpenDefaultEgressEditor(root string, applied []EgressPreference) (*DefaultEgressEditor, error) {
	editor := &DefaultEgressEditor{Root: root, Base: normalizeEgressPreferences(applied)}
	editor.Working = append([]EgressPreference(nil), editor.Base...)
	if strings.TrimSpace(root) == "" {
		return editor, nil
	}
	raw, err := os.ReadFile(defaultEgressDraftPath(root))
	if errors.Is(err, os.ErrNotExist) {
		return editor, nil
	}
	if err != nil {
		return editor, err
	}
	var draft defaultEgressDraftFile
	if json.Unmarshal(raw, &draft) != nil || draft.Version != defaultEgressDraftVersion {
		// Unknown or corrupt drafts are dropped instead of guessed at.
		_ = os.Remove(defaultEgressDraftPath(root))
		return editor, nil
	}
	if !egressIDsEqual(draft.Base, editor.Base) {
		_ = os.Remove(defaultEgressDraftPath(root))
		return editor, nil
	}
	editor.Working = normalizeEgressPreferences(draft.Working)
	editor.UpdatedAt = draft.UpdatedAt
	editor.Dirty = !egressPreferencesEqual(editor.Base, editor.Working)
	return editor, nil
}

// AppliedOrder is what the scheme should persist. It includes only adapters
// the user explicitly ranked; new physical adapters are appended at apply
// time by EffectiveEgressOrder.
func (e *DefaultEgressEditor) AppliedOrder() []EgressPreference {
	if e == nil {
		return nil
	}
	return normalizeEgressPreferences(e.Working)
}

// AppliedOrderForSave is the order to persist when the scheme is saved. It
// adds physical adapters that appeared after the draft was written so the
// next session shows the same rows the apply actually ranked. An empty draft
// stays empty: that is how the legacy priority plan remains in charge.
func (e *DefaultEgressEditor) AppliedOrderForSave(s network.Snapshot) []EgressPreference {
	if e == nil {
		return nil
	}
	return EffectiveEgressOrder(s, e.Working)
}

// WorkingOrRecommended returns the user's effective priority order when one is
// configured, or falls back to the live recommended physical adapter order so
// multi-NIC UI views always display an actionable ranked list.
func (e *DefaultEgressEditor) WorkingOrRecommended(s network.Snapshot) []EgressPreference {
	if e != nil && len(e.Working) > 0 {
		return EffectiveEgressOrder(s, e.Working)
	}
	return RecommendedPhysicalOrder(s)
}

// SetPrimary promotes id to slot #1 (the primary line). When the working order
// is still empty, it seeds the full physical adapter list from the snapshot
// first so every other physical NIC remains an ordered fallback behind id.
func (e *DefaultEgressEditor) SetPrimary(s network.Snapshot, id, name string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("缺少网卡标识")
	}
	return e.updateDraft(func() (bool, error) {
		if len(e.Working) == 0 {
			e.Working = RecommendedPhysicalOrder(s)
		}
		if idx := egressIndex(e.Working, id); idx >= 0 {
			if idx == 0 {
				return false, nil
			}
			item := e.Working[idx]
			if strings.TrimSpace(name) != "" {
				item.Name = strings.TrimSpace(name)
			}
			next := make([]EgressPreference, 0, len(e.Working))
			next = append(next, item)
			next = append(next, e.Working[:idx]...)
			next = append(next, e.Working[idx+1:]...)
			e.Working = next
			return true, nil
		}
		item := EgressPreference{ID: id, Name: strings.TrimSpace(name)}
		next := make([]EgressPreference, 0, len(e.Working)+1)
		next = append(next, item)
		next = append(next, e.Working...)
		e.Working = next
		return true, nil
	})
}

// MoveInSnapshot seeds from the snapshot's recommended order if Working is
// empty, then shifts id by delta positions.
func (e *DefaultEgressEditor) MoveInSnapshot(s network.Snapshot, id string, delta int) error {
	if delta == 0 {
		return nil
	}
	return e.updateDraft(func() (bool, error) {
		if len(e.Working) == 0 {
			e.Working = RecommendedPhysicalOrder(s)
		}
		from := egressIndex(e.Working, id)
		if from < 0 {
			return false, errors.New("排序项已不存在")
		}
		target := from + delta
		if target < 0 {
			target = 0
		}
		if target >= len(e.Working) {
			target = len(e.Working) - 1
		}
		if target == from {
			return false, nil
		}
		item := e.Working[from]
		rest := append([]EgressPreference(nil), e.Working[:from]...)
		rest = append(rest, e.Working[from+1:]...)
		next := make([]EgressPreference, 0, len(e.Working))
		next = append(next, rest[:target]...)
		next = append(next, item)
		next = append(next, rest[target:]...)
		e.Working = next
		return true, nil
	})
}

// ReplaceOrder replaces the working priority order with a normalized copy.
func (e *DefaultEgressEditor) ReplaceOrder(order []EgressPreference) error {
	normalized := normalizeEgressPreferences(order)
	return e.updateDraft(func() (bool, error) {
		if egressPreferencesEqual(e.Working, normalized) {
			return false, nil
		}
		e.Working = normalized
		return true, nil
	})
}

// materializedOrder ensures newly plugged physical adapters are materialized
// into the working order while preserving any existing VPN entries intact.
func (e *DefaultEgressEditor) materializedOrder(s network.Snapshot) []EgressPreference {
	if len(e.Working) == 0 {
		return RecommendedPhysicalOrder(s)
	}
	return EffectiveEgressOrder(s, e.Working)
}

func isPhysicalPref(s network.Snapshot, pref EgressPreference) bool {
	if ad, err := s.Adapter(pref.ID); err == nil {
		return isPhysicalAdapter(ad)
	}
	return true
}

// SetPhysicalPrimary promotes physical adapter id to the first physical slot,
// keeping any explicitly-ranked VPN slots in place and materializing newly
// plugged physical adapters cleanly.
func (e *DefaultEgressEditor) SetPhysicalPrimary(s network.Snapshot, id, name string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("缺少网卡标识")
	}
	return e.updateDraft(func() (bool, error) {
		full := e.materializedOrder(s)
		physPositions := make([]int, 0, len(full))
		fromPhys := -1
		for i, pref := range full {
			if isPhysicalPref(s, pref) {
				if pref.ID == id {
					fromPhys = len(physPositions)
				}
				physPositions = append(physPositions, i)
			}
		}
		if fromPhys == 0 {
			if egressPreferencesEqual(e.Working, full) {
				return false, nil
			}
			e.Working = full
			return true, nil
		}
		var chosen EgressPreference
		if fromPhys > 0 {
			chosen = full[physPositions[fromPhys]]
			if strings.TrimSpace(name) != "" {
				chosen.Name = strings.TrimSpace(name)
			}
			// Shift physical entries [0..fromPhys-1] down by one physical slot.
			for k := fromPhys; k > 0; k-- {
				full[physPositions[k]] = full[physPositions[k-1]]
			}
			full[physPositions[0]] = chosen
			e.Working = full
			return true, nil
		}
		// Not yet listed: insert at first physical slot (or index 0).
		chosen = EgressPreference{ID: id, Name: strings.TrimSpace(name)}
		insertAt := 0
		if len(physPositions) > 0 {
			insertAt = physPositions[0]
		}
		next := make([]EgressPreference, 0, len(full)+1)
		next = append(next, full[:insertAt]...)
		next = append(next, chosen)
		next = append(next, full[insertAt:]...)
		e.Working = next
		return true, nil
	})
}

// MovePhysical moves physical adapter id by delta among physical slots,
// materializing newly plugged adapters and preserving VPN slot positions.
func (e *DefaultEgressEditor) MovePhysical(s network.Snapshot, id string, delta int) error {
	if delta == 0 {
		return nil
	}
	return e.updateDraft(func() (bool, error) {
		full := e.materializedOrder(s)
		physPositions := make([]int, 0, len(full))
		fromPhys := -1
		for i, pref := range full {
			if isPhysicalPref(s, pref) {
				if pref.ID == id {
					fromPhys = len(physPositions)
				}
				physPositions = append(physPositions, i)
			}
		}
		if fromPhys < 0 {
			return false, errors.New("排序项已不存在")
		}
		targetPhys := fromPhys + delta
		if targetPhys < 0 {
			targetPhys = 0
		}
		if targetPhys >= len(physPositions) {
			targetPhys = len(physPositions) - 1
		}
		if targetPhys == fromPhys {
			return false, nil
		}
		return e.reorderPhysicalInFull(full, physPositions, fromPhys, targetPhys), nil
	})
}

// MovePhysicalTo moves physical adapter id to the 0-based physical index
// targetPhysIdx while keeping VPN slots untouched.
func (e *DefaultEgressEditor) MovePhysicalTo(s network.Snapshot, id string, targetPhysIdx int) error {
	return e.updateDraft(func() (bool, error) {
		full := e.materializedOrder(s)
		physPositions := make([]int, 0, len(full))
		fromPhys := -1
		for i, pref := range full {
			if isPhysicalPref(s, pref) {
				if pref.ID == id {
					fromPhys = len(physPositions)
				}
				physPositions = append(physPositions, i)
			}
		}
		if fromPhys < 0 {
			return false, errors.New("排序项已不存在")
		}
		if targetPhysIdx < 0 {
			targetPhysIdx = 0
		}
		if targetPhysIdx >= len(physPositions) {
			targetPhysIdx = len(physPositions) - 1
		}
		if targetPhysIdx == fromPhys {
			return false, nil
		}
		return e.reorderPhysicalInFull(full, physPositions, fromPhys, targetPhysIdx), nil
	})
}

func (e *DefaultEgressEditor) reorderPhysicalInFull(full []EgressPreference, physPositions []int, fromPhys, targetPhys int) bool {
	item := full[physPositions[fromPhys]]
	if targetPhys < fromPhys {
		for k := fromPhys; k > targetPhys; k-- {
			full[physPositions[k]] = full[physPositions[k-1]]
		}
	} else {
		for k := fromPhys; k < targetPhys; k++ {
			full[physPositions[k]] = full[physPositions[k+1]]
		}
	}
	full[physPositions[targetPhys]] = item
	e.Working = full
	return true
}

// ResetPhysicalOrder reorders physical slots to match physicalOrder while
// preserving any explicitly configured VPN slots in Working.
func (e *DefaultEgressEditor) ResetPhysicalOrder(s network.Snapshot, physicalOrder []EgressPreference) error {
	recommended := normalizeEgressPreferences(physicalOrder)
	return e.updateDraft(func() (bool, error) {
		if len(e.Working) == 0 {
			if egressPreferencesEqual(e.Working, recommended) {
				return false, nil
			}
			e.Working = recommended
			return true, nil
		}
		var vpns []EgressPreference
		for _, pref := range e.Working {
			if ad, err := s.Adapter(pref.ID); err == nil && !isPhysicalAdapter(ad) {
				vpns = append(vpns, pref)
			}
		}
		next := make([]EgressPreference, 0, len(recommended)+len(vpns))
		next = append(next, recommended...)
		next = append(next, vpns...)
		if egressPreferencesEqual(e.Working, next) {
			return false, nil
		}
		e.Working = next
		return true, nil
	})
}

func (e *DefaultEgressEditor) Move(id string, delta int) error {
	from := egressIndex(e.Working, id)
	if from < 0 {
		return errors.New("排序项已不存在")
	}
	if delta == 0 {
		return nil
	}
	return e.MoveTo(id, from+delta)
}

// MoveTo places id at the final position index (0-based), clamped. Drop
// targets use the row's displayed order minus one, so dropping onto row 3
// leaves the adapter at position 3.
func (e *DefaultEgressEditor) MoveTo(id string, index int) error {
	return e.updateDraft(func() (bool, error) {
		from := egressIndex(e.Working, id)
		if from < 0 {
			return false, errors.New("排序项已不存在")
		}
		rest := append([]EgressPreference(nil), e.Working[:from]...)
		rest = append(rest, e.Working[from+1:]...)
		if index < 0 {
			index = 0
		}
		if index > len(rest) {
			index = len(rest)
		}
		if index == from {
			return false, nil
		}
		item := e.Working[from]
		next := append([]EgressPreference(nil), rest[:index]...)
		next = append(next, item)
		next = append(next, rest[index:]...)
		e.Working = next
		return true, nil
	})
}

func (e *DefaultEgressEditor) Include(id, name string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("缺少网卡标识")
	}
	return e.updateDraft(func() (bool, error) {
		if egressIndex(e.Working, id) >= 0 {
			return false, errors.New("该网卡已在默认出口排序中")
		}
		e.Working = append(e.Working, EgressPreference{ID: id, Name: strings.TrimSpace(name)})
		return true, nil
	})
}

func (e *DefaultEgressEditor) Remove(id string) error {
	return e.updateDraft(func() (bool, error) {
		index := egressIndex(e.Working, id)
		if index < 0 {
			return false, nil
		}
		e.Working = append(e.Working[:index], e.Working[index+1:]...)
		return true, nil
	})
}

// Reset discards pending edits and returns to the applied order.
func (e *DefaultEgressEditor) Reset() error {
	e.Working = append([]EgressPreference(nil), e.Base...)
	e.Dirty = false
	return e.saveDraft()
}

// Commit adopts the working order after a successful apply and removes the
// draft file, so a restart sees the same order as the applied scheme.
func (e *DefaultEgressEditor) Commit() error {
	e.Base = append([]EgressPreference(nil), e.Working...)
	e.Dirty = false
	return e.saveDraft()
}

// AdoptApplied refreshes the base after an external apply (for example the
// auto-apply path). The draft file is removed: the scheme now carries that
// order, so keeping a draft against the old base would only be discarded later.
func (e *DefaultEgressEditor) AdoptApplied(applied []EgressPreference) error {
	e.Base = normalizeEgressPreferences(applied)
	e.Working = append([]EgressPreference(nil), e.Base...)
	e.Dirty = false
	return e.saveDraft()
}

func (e *DefaultEgressEditor) updateDraft(fn func() (bool, error)) error {
	beforeWorking := append([]EgressPreference(nil), e.Working...)
	beforeDirty := e.Dirty
	beforeUpdated := e.UpdatedAt
	changed, err := fn()
	if err != nil {
		e.Working, e.Dirty, e.UpdatedAt = beforeWorking, beforeDirty, beforeUpdated
		return err
	}
	if !changed {
		return nil
	}
	e.Dirty = !egressPreferencesEqual(e.Base, e.Working)
	if err = e.saveDraft(); err != nil {
		e.Working, e.Dirty, e.UpdatedAt = beforeWorking, beforeDirty, beforeUpdated
		_ = e.saveDraft()
		return err
	}
	return nil
}

func (e *DefaultEgressEditor) saveDraft() error {
	if strings.TrimSpace(e.Root) == "" {
		return nil
	}
	path := defaultEgressDraftPath(e.Root)
	if !e.Dirty {
		err := os.Remove(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	e.UpdatedAt = time.Now().Format(time.RFC3339)
	draft := defaultEgressDraftFile{
		Version:   defaultEgressDraftVersion,
		UpdatedAt: e.UpdatedAt,
		Base:      e.Base,
		Working:   e.Working,
	}
	raw, err := json.MarshalIndent(draft, "", "  ")
	if err != nil {
		return err
	}
	return storage.WritePrivateFileAtomic(path, raw)
}
