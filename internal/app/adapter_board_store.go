package app

import (
	"encoding/json"
	"net-router/internal/network"
	"net-router/internal/storage"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	boardViewFileName    = "adapter-board-view.json"
	boardViewFileVersion = 1
)

// boardViewFile keeps the board's view preferences across restarts. It is a
// display preference only: nothing here changes routing or firewall state.
type boardViewFile struct {
	Version   int      `json:"Version"`
	UpdatedAt string   `json:"UpdatedAt"`
	Hidden    []string `json:"Hidden"`
	Sort      int      `json:"Sort"`
}

func boardViewPath(root string) string {
	return filepath.Join(root, boardViewFileName)
}

// loadBoardView returns the saved hidden groups and sort mode. A missing or
// unreadable file falls back to the defaults instead of failing startup.
func loadBoardView(root string) (map[string]bool, int) {
	if strings.TrimSpace(root) == "" {
		return nil, 0
	}
	raw, err := os.ReadFile(boardViewPath(root))
	if err != nil {
		return nil, 0
	}
	var saved boardViewFile
	if err = json.Unmarshal(raw, &saved); err != nil || saved.Version != boardViewFileVersion {
		// Unknown versions are ignored rather than guessed at.
		return nil, 0
	}
	hidden := make(map[string]bool, len(saved.Hidden))
	for _, key := range saved.Hidden {
		if key = strings.TrimSpace(key); key != "" {
			hidden[key] = true
		}
	}
	if saved.Sort < 0 || saved.Sort >= len(boardSortLabels) {
		saved.Sort = boardSortOnline
	}
	return hidden, saved.Sort
}

func saveBoardView(root string, hidden map[string]bool, sortMode int) error {
	if strings.TrimSpace(root) == "" {
		return nil
	}
	keys := make([]string, 0, len(hidden))
	for key, value := range hidden {
		if value {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	if sortMode < 0 || sortMode >= len(boardSortLabels) {
		sortMode = boardSortOnline
	}
	raw, err := json.MarshalIndent(boardViewFile{
		Version:   boardViewFileVersion,
		UpdatedAt: time.Now().Format(time.RFC3339),
		Hidden:    keys,
		Sort:      sortMode,
	}, "", "  ")
	if err != nil {
		return err
	}
	return storage.WritePrivateFileAtomic(boardViewPath(root), append(raw, '\n'))
}

// persistBoardView writes the current display preferences. Wiring this into a
// click handler means a write failure must be reported, not silently dropped.
func (a *App) persistBoardView() {
	if err := saveBoardView(a.engine.Store.Root, a.adapterBoard.Hidden, a.adapterBoard.Sort); err != nil {
		a.status = "网卡看板设置保存失败：" + err.Error()
	}
}

// boardAdapterNetwork summarizes the card's most useful address and its
// default gateway, so a look at the board is enough to spot a misrouted line.
func boardAdapterNetwork(adapter network.Adapter, routes []network.Route) (string, string) {
	ip := ""
	for _, address := range adapter.Addresses {
		host := strings.TrimSpace(strings.SplitN(address, "/", 2)[0])
		lower := strings.ToLower(host)
		if host == "" || strings.HasPrefix(lower, "fe80") || strings.HasPrefix(lower, "169.254") || strings.HasPrefix(lower, "127.") {
			continue
		}
		is4 := !strings.Contains(host, ":")
		if ip == "" || is4 {
			ip = host
		}
		if is4 {
			break
		}
	}
	gateway := ""
	for _, route := range routes {
		if route.Prefix != "0.0.0.0/0" && route.Prefix != "::/0" {
			continue
		}
		if adapter.ID != "" && route.InterfaceID != adapter.ID && route.InterfaceName != adapter.Name {
			continue
		}
		if route.NextHop != "" && route.NextHop != "0.0.0.0" && route.NextHop != "::" {
			gateway = route.NextHop
			if route.Prefix == "0.0.0.0/0" {
				break
			}
		}
	}
	return ip, gateway
}
