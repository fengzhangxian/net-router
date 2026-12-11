package app

import (
	"sync"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"
)

// Screen.WorkArea and window geometry are already DIPs in mygo, including Windows.
// Do not divide them by ScaleFactor a second time.
func initialWindowBounds(work mygo.Rectangle) mygo.Rectangle {
	if work.Width <= 0 || work.Height <= 0 {
		return mygo.Rectangle{Width: 1220, Height: 860}
	}
	margin := min(24, min(work.Width, work.Height)/20)
	w, h := min(1220, work.Width-2*margin), min(860, work.Height-2*margin)
	return mygo.Rectangle{X: work.X + (work.Width-w)/2, Y: work.Y + (work.Height-h)/2, Width: w, Height: h}
}

func minimumWindowSize(work mygo.Rectangle) (int, int) {
	if work.Width <= 0 || work.Height <= 0 {
		return 800, 560
	}
	return min(800, work.Width), min(560, work.Height)
}

func fitWindowBounds(bounds, work mygo.Rectangle) mygo.Rectangle {
	if work.Width <= 0 || work.Height <= 0 {
		return bounds
	}
	bounds.Width = min(bounds.Width, work.Width)
	bounds.Height = min(bounds.Height, work.Height)
	bounds.X = max(work.X, min(bounds.X, work.X+work.Width-bounds.Width))
	bounds.Y = max(work.Y, min(bounds.Y, work.Y+work.Height-bounds.Height))
	return bounds
}

// installDisplayAdaptation runs on the UI thread after the window is created.
// Changing displays updates resize limits without fighting ordinary window moves.
func installDisplayAdaptation(win *mygo.Window) {
	updateMinimum := func() {
		work := mygo.Screen.DisplayMatching(win.Bounds()).WorkArea
		win.SetMinimumSize(minimumWindowSize(work))
	}
	// Moving across displays can change the DPI and therefore the work area in
	// DIPs. Debounce so dragging does not enumerate monitors for every event.
	var moveMu sync.Mutex
	var moveTimer *time.Timer
	var closed bool
	offMove := win.OnMove(func() {
		moveMu.Lock()
		defer moveMu.Unlock()
		if closed {
			return
		}
		if moveTimer != nil {
			moveTimer.Stop()
		}
		moveTimer = time.AfterFunc(180*time.Millisecond, func() {
			moveMu.Lock()
			isClosed := closed
			moveMu.Unlock()
			if isClosed {
				return
			}
			win.Update(func() {
				moveMu.Lock()
				isClosed := closed
				moveMu.Unlock()
				if isClosed {
					return
				}
				updateMinimum()
			})
		})
	})
	offDisplays := mygo.Screen.OnDisplaysChanged(func() {
		moveMu.Lock()
		if closed {
			moveMu.Unlock()
			return
		}
		if moveTimer != nil {
			moveTimer.Stop()
		}
		moveMu.Unlock()
		updateMinimum()
		if win.IsMaximized() || win.IsFullScreen() {
			return
		}
		bounds := win.Bounds()
		work := mygo.Screen.DisplayMatching(bounds).WorkArea
		if fitted := fitWindowBounds(bounds, work); fitted != bounds {
			win.SetBounds(fitted)
		}
	})
	win.OnClosed(func() {
		moveMu.Lock()
		closed = true
		if moveTimer != nil {
			moveTimer.Stop()
			moveTimer = nil
		}
		moveMu.Unlock()
		offMove()
		offDisplays()
	})
}

// compactChrome reports whether the window is too narrow for decorative
// header content. The main thread can hide breadcrumbs or text labels while
// keeping primary actions visible.
func compactChrome(c *ui.Context) bool {
	width, _ := c.Size()
	return width < 1080
}

// pageLayout keeps more room for forms on narrow windows. Call from view code,
// rather than changing package constants during a frame.
func pageLayout(c *ui.Context) (sidebar, padding float32) {
	if compactChrome(c) {
		return 190, 14
	}
	return sideWidth, pagePadding
}

// adaptivePageBody provides a single clean vertical scroll container for
// non-list pages. The top bar and status bar stay pinned outside it.
func adaptivePageBody(c *ui.Context, content func()) {
	adaptivePageBodyWithScroll(c, nil, content)
}

func adaptivePageBodyWithScroll(c *ui.Context, scroll *ui.ScrollState, content func()) {
	_, padding := pageLayout(c)
	s := ui.Scroll(c).Grow(1).MinHeight(0).FillWidth()
	if scroll != nil {
		s.TrackScroll(scroll)
	}
	s.Children(func() {
		ui.Column(c).FillWidth().Shrink(0).Padding(14, padding, 18, padding).Children(content)
	})
}
