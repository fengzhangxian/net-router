package network

import (
	"sync"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// ChangeWatcher delivers coalesced Windows route and interface change
// notifications. It is intentionally edge-triggered: callers still take a
// full snapshot and reconcile, so duplicate notifications are harmless.
type ChangeWatcher struct {
	events    chan struct{}
	route     *winipcfg.RouteChangeCallback
	iface     *winipcfg.InterfaceChangeCallback
	closeOnce sync.Once
}

func NewChangeWatcher() (*ChangeWatcher, error) {
	watcher := &ChangeWatcher{events: make(chan struct{}, 1)}
	route, err := winipcfg.RegisterRouteChangeCallback(func(winipcfg.MibNotificationType, *winipcfg.MibIPforwardRow2) {
		watcher.signal()
	})
	if err != nil {
		return nil, err
	}
	iface, err := winipcfg.RegisterInterfaceChangeCallback(func(winipcfg.MibNotificationType, *winipcfg.MibIPInterfaceRow) {
		watcher.signal()
	})
	if err != nil {
		_ = route.Unregister()
		return nil, err
	}
	watcher.route = route
	watcher.iface = iface
	return watcher, nil
}

func (w *ChangeWatcher) Events() <-chan struct{} {
	return w.events
}

func (w *ChangeWatcher) Close() {
	w.closeOnce.Do(func() {
		if w.route != nil {
			_ = w.route.Unregister()
		}
		if w.iface != nil {
			_ = w.iface.Unregister()
		}
	})
}

func (w *ChangeWatcher) signal() {
	select {
	case w.events <- struct{}{}:
	default:
	}
}
