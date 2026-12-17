package gateway

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Engine owns Net Router's high-priority transparent gateway lifecycle:
//   - Built-in rule-aware real-IP DNS (127.0.0.53:53 for NRPT + port-53 TUN hijack)
//   - Windows NRPT catch-all "." policy (cleanly removed on shutdown & startup)
//   - High-priority WinTUN adapter (/1 routes beating any proxy client's /0 TUN)
//   - Live atomic policy updates with zero connection drops
type Engine struct {
	lifecycleMu sync.Mutex // serializes Start / Stop teardown cleanly
	mu          sync.Mutex
	cfg         Config
	running     bool
	nrptActive  bool
	lastError   string
	tun         *tunDataPlane
	wfpGuard    *dnsWFPGuard
	dns         *DNSResolver
	ipCache     *IPDomainCache
	policy      atomic.Pointer[PolicySnapshot]

	lastErrLogNS atomic.Int64

	dynProxyPacked    atomic.Uint64 // (uint64(port)<<32) | uint64(pid)
	dynProxyCheckedNS atomic.Int64
	dynProxyRefreshing atomic.Bool

	activeTCP       atomic.Int64
	activeUDP       atomic.Int64
	activeDNSTUN    atomic.Int64
	totalDirect     atomic.Uint64
	totalVPN        atomic.Uint64
	totalProxy      atomic.Uint64
	totalBypassLoop atomic.Uint64
}

func NewEngine(cfg Config) *Engine {
	cfg = cfg.normalized()
	ipCache := NewIPDomainCache()
	e := &Engine{
		cfg:     cfg,
		ipCache: ipCache,
	}
	e.dns = NewDNSResolver(e.Policy, ipCache, cfg.LogFunc)
	e.dns.SetDynamicProxyChecker(e.isDynamicProxyPID)
	return e
}

func (e *Engine) Policy() *PolicySnapshot {
	return e.policy.Load()
}

// UpdatePolicy atomically swaps the live routing policy without restarting the
// WinTUN adapter or dropping active sessions.
func (e *Engine) UpdatePolicy(snap *PolicySnapshot) {
	if snap == nil {
		return
	}
	snap.Prepare()
	prev := e.policy.Swap(snap)
	if e.dns != nil {
		if prev == nil || prev.UpstreamProxyAddr != snap.UpstreamProxyAddr {
			ResetBareProxyProtoCache()
		}
		if prev == nil || prev.dnsPolicyFingerprint != snap.dnsPolicyFingerprint {
			resetDoH := prev == nil ||
				prev.DirectNIC.ID != snap.DirectNIC.ID || prev.DirectNIC.LocalIP != snap.DirectNIC.LocalIP ||
				prev.ProxyUplinkNIC.ID != snap.ProxyUplinkNIC.ID || prev.ProxyUplinkNIC.LocalIP != snap.ProxyUplinkNIC.LocalIP ||
				prev.ProxyTUNAdapter.ID != snap.ProxyTUNAdapter.ID || prev.ProxyTUNAdapter.LocalIP != snap.ProxyTUNAdapter.LocalIP
			if !resetDoH && len(prev.RouteRules) == len(snap.RouteRules) {
				for i := range snap.RouteRules {
					if prev.RouteRules[i].TargetAdapter.LocalIP != snap.RouteRules[i].TargetAdapter.LocalIP {
						resetDoH = true
						break
					}
				}
			} else if !resetDoH {
				resetDoH = true
			}
			e.dns.FlushCachePreserveDoH(resetDoH)
		}
	}
}

// Start brings up the loopback DNS server, WinTUN /1 data plane, and optional
// Windows NRPT catch-all rule. Any failure rolls back all partial state cleanly.
func (e *Engine) Start(initial *PolicySnapshot) error {
	e.lifecycleMu.Lock()
	defer e.lifecycleMu.Unlock()
	e.mu.Lock()
	if initial != nil {
		initial.Prepare()
		e.policy.Store(initial)
	}
	if e.running {
		e.mu.Unlock()
		return nil
	}
	cfg := e.cfg
	e.mu.Unlock()

	// Always clean any stale NRPT entry from a previous crash before starting.
	_ = CleanupNRPT()

	if err := e.dns.StartLoopback(cfg.NRPTDNSIP); err != nil {
		e.mu.Lock()
		e.lastError = err.Error()
		e.mu.Unlock()
		return fmt.Errorf("启动透明网关 DNS 失败：%w", err)
	}

	tun, err := startTUNDataPlane(cfg, e)
	if err != nil {
		e.dns.Close()
		e.mu.Lock()
		e.lastError = err.Error()
		e.mu.Unlock()
		return fmt.Errorf("启动透明网关虚拟网卡失败：%w", err)
	}

	// Install dynamic WFP Hard-Permit for Net Router's own loopback DNS and
	// WinTUN port-53 traffic so strict-route third-party proxies (e.g. FlClash)
	// cannot block Windows Dnscache from reaching 127.0.0.53:53.
	wfpGuard, wfpErr := openDNSPermitWFP(cfg.NRPTDNSIP, tun.LUID())
	if wfpErr != nil && cfg.LogFunc != nil {
		cfg.LogFunc("安装 WFP 本地 DNS 放行规则警告：" + wfpErr.Error())
	}

	var nrptWarning string
	nrptActive := false
	if cfg.EnableNRPT {
		probeErr := probeLoopbackDNSReachable(cfg.NRPTDNSIP)
		if probeErr != nil {
			// If an equal-weight 0xFFFF sublayer sorted ahead of our low GUID,
			// retry once with a high-GUID sublayer before deciding.
			if altGuard, altErr := openDNSPermitWFPWithPriority(cfg.NRPTDNSIP, tun.LUID(), true); altErr == nil && altGuard != nil {
				if wfpGuard != nil {
					wfpGuard.Close()
				}
				wfpGuard = altGuard
				probeErr = probeLoopbackDNSReachable(cfg.NRPTDNSIP)
			}
		}
		if probeErr != nil {
			// NEVER point Windows NRPT at an unreachable 127.0.0.53:53, or all
			// system DNS resolution (including Google) will stall.
			nrptWarning = fmt.Sprintf("本地 DNS (%s:53) 被外部代理严格防火墙拦截（%v），已跳过系统 NRPT 接管以防断网", cfg.NRPTDNSIP, probeErr)
			if cfg.LogFunc != nil {
				cfg.LogFunc(nrptWarning)
			}
		} else {
			if nrptErr := InstallNRPT(cfg.NRPTDNSIP); nrptErr != nil {
				// Roll back WFP + WinTUN + DNS outside e.mu so fatal callbacks cannot deadlock.
				if wfpGuard != nil {
					wfpGuard.Close()
				}
				tun.Close()
				e.dns.Close()
				e.mu.Lock()
				e.lastError = nrptErr.Error()
				e.mu.Unlock()
				return fmt.Errorf("安装系统域名策略（NRPT）失败：%w", nrptErr)
			}
			nrptActive = true
		}
	}

	e.mu.Lock()
	e.tun = tun
	e.wfpGuard = wfpGuard
	e.nrptActive = nrptActive
	e.running = true
	e.lastError = nrptWarning
	e.mu.Unlock()
	if cfg.LogFunc != nil {
		cfg.LogFunc(fmt.Sprintf("高优先级透明网关已启动：网卡=%s (%s)，NRPT=%t (%s:53)，WFP放行=%t", cfg.AdapterName, cfg.TunnelCIDR, nrptActive, cfg.NRPTDNSIP, wfpGuard != nil))
	}
	return nil
}

// RepairRoutes re-installs the WinTUN /1 routes (and retries NRPT if inactive)
// without tearing down active TCP/UDP sessions, recovering cleanly after sleep
// or external VPN/proxy route interference.
func (e *Engine) RepairRoutes() error {
	e.lifecycleMu.Lock()
	defer e.lifecycleMu.Unlock()

	e.mu.Lock()
	running := e.running
	tun := e.tun
	cfg := e.cfg
	nrptActive := e.nrptActive
	e.mu.Unlock()

	if !running || tun == nil {
		return nil
	}
	if err := tun.RepairRoutes(); err != nil {
		return err
	}
	if cfg.EnableNRPT && !nrptActive {
		if probeLoopbackDNSReachable(cfg.NRPTDNSIP) == nil {
			if err := InstallNRPT(cfg.NRPTDNSIP); err == nil {
				e.mu.Lock()
				e.nrptActive = true
				e.lastError = ""
				e.mu.Unlock()
			}
		}
	}
	if cfg.LogFunc != nil {
		cfg.LogFunc("已自动修复透明网关 /1 路由表")
	}
	return nil
}

// RetryNRPT attempts to enable NRPT when the gateway is running but NRPT was
// skipped at startup (e.g. a temporary port-53 conflict cleared later).
// Serializes on lifecycleMu so Stop() cannot race and leave an orphan NRPT rule.
func (e *Engine) RetryNRPT() {
	e.lifecycleMu.Lock()
	defer e.lifecycleMu.Unlock()

	e.mu.Lock()
	running := e.running
	cfg := e.cfg
	nrptActive := e.nrptActive
	e.mu.Unlock()
	if !running || !cfg.EnableNRPT || nrptActive {
		return
	}
	if probeLoopbackDNSReachable(cfg.NRPTDNSIP) != nil {
		return
	}
	if err := InstallNRPT(cfg.NRPTDNSIP); err == nil {
		e.mu.Lock()
		if !e.running {
			e.mu.Unlock()
			_ = CleanupNRPT()
			return
		}
		e.nrptActive = true
		e.lastError = ""
		e.mu.Unlock()
		if cfg.LogFunc != nil {
			cfg.LogFunc("NRPT 策略已自动恢复激活")
		}
	}
}

// Stop removes the NRPT policy, closes the WinTUN adapter (immediately purging
// /1 routes), and shuts down the loopback DNS server.
func (e *Engine) Stop() {
	e.lifecycleMu.Lock()
	defer e.lifecycleMu.Unlock()

	e.mu.Lock()
	if !e.running && e.tun == nil && !e.nrptActive && e.wfpGuard == nil {
		e.mu.Unlock()
		return
	}
	tun := e.tun
	wfpGuard := e.wfpGuard
	hadNRPT := e.nrptActive
	e.running = false
	e.nrptActive = false
	e.tun = nil
	e.wfpGuard = nil
	e.mu.Unlock()

	if hadNRPT {
		_ = CleanupNRPT()
	}
	if wfpGuard != nil {
		wfpGuard.Close()
	}
	if tun != nil {
		tun.Close()
	}
	if e.dns != nil {
		e.dns.Close()
	}
	if e.cfg.LogFunc != nil {
		e.cfg.LogFunc("高优先级透明网关已停止并清理系统策略")
	}
}

// handleFatalDataPlaneError tears down the WinTUN /1 routes and NRPT if the
// WinTUN receive loop suffers a fatal unrecoverable session loss, preventing
// a silent system-wide network blackhole.
func (e *Engine) handleFatalDataPlaneError(err error) {
	if err == nil {
		return
	}
	e.mu.Lock()
	if !e.running {
		e.mu.Unlock()
		return
	}
	e.lastError = "WinTUN 数据面异常中断：" + err.Error()
	e.mu.Unlock()
	if e.cfg.LogFunc != nil {
		e.cfg.LogFunc("WinTUN 数据面异常中断，自动清理 /1 路由与 NRPT 以防断网：" + err.Error())
	}
	go e.Stop()
}

func (e *Engine) Running() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.running
}

func (e *Engine) TunnelLUID() uint64 {
	e.mu.Lock()
	tun := e.tun
	e.mu.Unlock()
	if tun == nil {
		return 0
	}
	return tun.LUID()
}

func (e *Engine) Stats() Stats {
	e.mu.Lock()
	running := e.running
	nrpt := e.nrptActive
	lastErr := e.lastError
	cfg := e.cfg
	e.mu.Unlock()

	upstream := ""
	if snap := e.policy.Load(); snap != nil {
		upstream = snap.UpstreamProxyAddr
		if upstream == "" && snap.ProxyTUNAdapter.Valid() {
			upstream = "TUN:" + snap.ProxyTUNAdapter.Name
		}
	}
	var dnsCount uint64
	if e.dns != nil {
		dnsCount = e.dns.TotalQueries()
	}
	return Stats{
		Running:         running,
		AdapterName:     cfg.AdapterName,
		TunnelIP:        cfg.TunnelCIDR,
		NRPTActive:      nrpt,
		UpstreamProxy:   upstream,
		ActiveTCP:       e.activeTCP.Load(),
		ActiveUDP:       e.activeUDP.Load(),
		TotalDirect:     e.totalDirect.Load(),
		TotalVPN:        e.totalVPN.Load(),
		TotalProxy:      e.totalProxy.Load(),
		TotalDNS:        dnsCount,
		TotalBypassLoop: e.totalBypassLoop.Load(),
		LastError:       lastErr,
	}
}

// TraceDecision evaluates how the live Gateway will route a flow right now.
func (e *Engine) TraceDecision(req FlowRequest) Decision {
	return Decide(e.Policy(), req)
}

// LookupDomainForIP exposes the live IP -> Domain cache for diagnostics/tracing.
func (e *Engine) LookupDomainForIP(ip netip.Addr) string {
	if e.ipCache == nil {
		return ""
	}
	return e.ipCache.Lookup(ip)
}

// isDynamicProxyPID refreshes the listening PID for port at most once every 2s
// using lock-free atomics + CAS single-refresher so hot flows never contend.
func (e *Engine) isDynamicProxyPID(port uint16, pid uint32) bool {
	if port == 0 || pid == 0 {
		return false
	}
	nowNS := time.Now().UnixNano()
	packed := e.dynProxyPacked.Load()
	cachedPort := uint16(packed >> 32)
	cachedPID := uint32(packed)
	if cachedPort == port {
		ttl := int64(2 * time.Second)
		if cachedPID == 0 || cachedPID != pid {
			// Re-verify quickly when a non-matching PID appears so restarted elevated
			// proxy processes recover anti-loop exemption within ~250ms.
			ttl = int64(250 * time.Millisecond)
		}
		if nowNS-e.dynProxyCheckedNS.Load() < ttl {
			return cachedPID != 0 && cachedPID == pid
		}
	}
	if !e.dynProxyRefreshing.CompareAndSwap(false, true) {
		return cachedPort == port && cachedPID != 0 && cachedPID == pid
	}
	defer e.dynProxyRefreshing.Store(false)

	proc, ok := FindTCPListenerProcess(port)
	var livePID uint32
	if ok {
		livePID = proc.PID
	}
	e.dynProxyPacked.Store((uint64(port) << 32) | uint64(livePID))
	e.dynProxyCheckedNS.Store(time.Now().UnixNano())
	return livePID != 0 && livePID == pid
}

func (e *Engine) logErrorThrottled(msg string) {
	if e.cfg.LogFunc == nil {
		return
	}
	now := time.Now().UnixNano()
	prev := e.lastErrLogNS.Load()
	if now-prev < int64(5*time.Second) {
		return
	}
	if e.lastErrLogNS.CompareAndSwap(prev, now) {
		e.cfg.LogFunc(msg)
	}
}

func (e *Engine) recordDecisionMetric(dec Decision) {
	if strings.HasPrefix(dec.MatchedRule, "anti-loop:") {
		e.totalBypassLoop.Add(1)
		return
	}
	switch dec.Action {
	case ActionProxy:
		e.totalProxy.Add(1)
	case ActionDirect:
		if dec.Adapter.IsTunnel {
			e.totalVPN.Add(1)
		} else {
			e.totalDirect.Add(1)
		}
	}
}
