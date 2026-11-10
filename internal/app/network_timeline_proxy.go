package app

import (
	"net/http"
	"sort"
	"time"
)

// 每分钟最多读取一次代理组当前选择；失败时保留上一次观测，不推断切换原因。
func (a *App) observeProxySelections(now time.Time) {
	state := &a.networkRecovery
	state.mu.Lock()
	if !state.proxyObservedAt.IsZero() && now.Sub(state.proxyObservedAt) < time.Minute {
		state.mu.Unlock()
		return
	}
	state.proxyObservedAt = now
	state.mu.Unlock()
	controller, err := configuredFlClashController(a.engine.Store.Root)
	if err != nil {
		return
	}
	var response struct {
		Proxies map[string]struct {
			Now string `json:"now"`
		} `json:"proxies"`
	}
	if err = getFlClashControllerJSON(&http.Client{Timeout: 2 * time.Second}, controller, "/proxies", &response); err != nil {
		return
	}
	selections := map[string]string{}
	for name, proxy := range response.Proxies {
		if proxy.Now != "" {
			selections[name] = proxy.Now
		}
	}
	state.observeSelections(now, selections)
}

func (s *networkRecoveryState) observeSelections(now time.Time, next map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var names []string
	for name := range next {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		previous, known := s.proxySelections[name]
		if known && previous != next[name] {
			s.appendLocked(now, networkPhaseDone, "观察到代理组 "+name+" 切换："+previous+" → "+next[name]+"（原因未知）")
		}
	}
	s.proxySelections = next
}

func (a *App) recordConfigurationEvent(label string, err error) {
	phase, reason := networkPhaseDone, label+"完成"
	if err != nil {
		phase, reason = networkPhaseWaiting, label+"失败，请查看应用详情"
	}
	a.networkRecovery.mu.Lock()
	a.networkRecovery.appendLocked(time.Now(), phase, reason)
	a.networkRecovery.mu.Unlock()
}
