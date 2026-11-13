package app

import (
	"sync"
	"time"

	"github.com/egoist/mygo"
)

// WindowState is the last normal (non-maximized) window geometry. It lives in
// app-settings.json, so applying or saving other preferences must keep these
// fields intact.
type WindowState struct {
	X      int
	Y      int
	Width  int
	Height int
}

// restoredWindowBounds returns the saved geometry clamped into the current
// work area, so a removed display or a resolution change cannot strand the
// window off screen. ok is false when no usable size was saved.
func restoredWindowBounds(state WindowState, work mygo.Rectangle) (mygo.Rectangle, bool) {
	if state.Width <= 0 || state.Height <= 0 {
		return mygo.Rectangle{}, false
	}
	minWidth, minHeight := minimumWindowSize(work)
	bounds := mygo.Rectangle{
		X:      state.X,
		Y:      state.Y,
		Width:  max(state.Width, minWidth),
		Height: max(state.Height, minHeight),
	}
	return fitWindowBounds(bounds, work), true
}

// saveWindowState is called on the UI thread. It copies the current settings
// so appearance, contrast and configuration-history preferences are all kept.
func (a *App) saveWindowState(bounds mygo.Rectangle) {
	if bounds.Width <= 0 || bounds.Height <= 0 {
		return
	}
	settings := a.appSettings
	if settings.Version == 0 {
		// Startup may still be reading settings. Load before writing instead of
		// saving a zero-value struct over the user's preferences.
		loaded, err := a.appSettingsStore.Load()
		if err != nil {
			return
		}
		settings = loaded
	}
	settings.WindowX, settings.WindowY = bounds.X, bounds.Y
	settings.WindowWidth, settings.WindowHeight = bounds.Width, bounds.Height
	if err := a.appSettingsStore.Save(settings); err != nil {
		a.status = "窗口位置保存失败：" + err.Error()
		return
	}
	a.appSettings = settings
	if a.settingsBaselineSet {
		a.settingsBaseline.WindowX, a.settingsBaseline.WindowY = bounds.X, bounds.Y
		a.settingsBaseline.WindowWidth, a.settingsBaseline.WindowHeight = bounds.Width, bounds.Height
	}
}

// windowStateTracker captures normal bounds and debounces disk writes.
type windowStateTracker struct {
	win  *mygo.Window
	save func(mygo.Rectangle)

	mu     sync.Mutex
	normal mygo.Rectangle
	timer  *time.Timer
	closed bool
}

func (t *windowStateTracker) capture() {
	if t.win.IsMinimized() || t.win.IsMaximized() || t.win.IsFullScreen() {
		return
	}
	bounds := t.win.Bounds()
	if bounds.Width <= 0 || bounds.Height <= 0 {
		return
	}
	t.mu.Lock()
	t.normal = bounds
	t.mu.Unlock()
	t.schedule()
}

func (t *windowStateTracker) schedule() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	if t.timer != nil {
		t.timer.Stop()
	}
	// Save on the UI thread: the settings store also holds appearance and
	// configuration-history preferences and must not be written concurrently.
	t.timer = time.AfterFunc(450*time.Millisecond, func() {
		t.win.Update(t.saveNow)
	})
}

func (t *windowStateTracker) saveNow() {
	t.mu.Lock()
	if t.timer != nil {
		t.timer.Stop()
		t.timer = nil
	}
	bounds := t.normal
	closed := t.closed
	t.mu.Unlock()
	if closed || bounds.Width <= 0 || bounds.Height <= 0 {
		return
	}
	t.save(bounds)
}

func (t *windowStateTracker) stop() {
	t.mu.Lock()
	t.closed = true
	if t.timer != nil {
		t.timer.Stop()
		t.timer = nil
	}
	t.mu.Unlock()
}

// installWindowStatePersistence saves the last normal geometry while the user
// moves or resizes the window, and once more when it is closed.
func installWindowStatePersistence(win *mygo.Window, save func(mygo.Rectangle), initial mygo.Rectangle) {
	tracker := &windowStateTracker{win: win, save: save, normal: initial}
	offMove := win.OnMove(tracker.capture)
	offResize := win.OnResize(tracker.capture)
	offRestore := win.OnRestore(tracker.capture)
	offClose := win.OnClose(func(*mygo.CloseEvent) { tracker.saveNow() })
	win.OnClosed(func() {
		tracker.stop()
		offMove()
		offResize()
		offRestore()
		offClose()
	})
}
