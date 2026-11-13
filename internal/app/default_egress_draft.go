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
