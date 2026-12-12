//go:build darwin

package app

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/egoist/mygo"
)

func foregroundWindowProgram() (WindowProgram, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/osascript", "-e",
		`tell application "System Events" to get {name, unix id} of first application process whose frontmost is true`).Output()
	if err != nil {
		return WindowProgram{}, fmt.Errorf("读取前台应用失败：%w", err)
	}
	parts := strings.Split(strings.TrimSpace(string(out)), ",")
	if len(parts) < 1 {
		return WindowProgram{}, fmt.Errorf("没有检测到前台窗口")
	}
	appName := strings.TrimSpace(parts[0])
	if appName == "" {
		return WindowProgram{}, fmt.Errorf("没有检测到前台窗口")
	}
	if strings.EqualFold(appName, "Net Router") {
		return WindowProgram{}, fmt.Errorf("检测到 Net Router 自身；请在倒计时内切换到目标程序")
	}
	var exePath string
	if len(parts) >= 2 {
		pid := strings.TrimSpace(parts[1])
		if pid != "" {
			if pOut, pErr := exec.CommandContext(ctx, "/bin/ps", "-p", pid, "-o", "comm=").Output(); pErr == nil {
				exePath = strings.TrimSpace(string(pOut))
			}
		}
	}
	procName := appName
	if exePath != "" {
		procName = filepath.Base(exePath)
	}
	return WindowProgram{Title: appName, Process: procName, Path: exePath}, nil
}

func listRunningPrograms() ([]WindowProgram, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/ps", "-axo", "comm=").Output()
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	var programs []WindowProgram
	for _, line := range strings.Split(string(out), "\n") {
		rawPath := strings.TrimSpace(line)
		if rawPath == "" {
			continue
		}
		name := filepath.Base(rawPath)
		if name == "" || name == "." || strings.HasPrefix(name, "-") {
			continue
		}
		key := strings.ToLower(rawPath)
		if seen[key] {
			continue
		}
		seen[key] = true
		path := ""
		if filepath.IsAbs(rawPath) {
			path = rawPath
		}
		programs = append(programs, WindowProgram{Process: name, Path: path})
	}
	sort.Slice(programs, func(i, j int) bool {
		return strings.ToLower(programChoiceLabel(programs[i])) < strings.ToLower(programChoiceLabel(programs[j]))
	})
	return programs, nil
}

func resolveDarwinBundleExecutable(selected string) (string, string) {
	selected = strings.TrimSpace(selected)
	if !strings.HasSuffix(strings.ToLower(selected), ".app") {
		return filepath.Base(selected), selected
	}
	macosDir := filepath.Join(selected, "Contents", "MacOS")
	entries, err := os.ReadDir(macosDir)
	if err == nil {
		appStem := strings.TrimSuffix(filepath.Base(selected), filepath.Ext(selected))
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			if strings.EqualFold(entry.Name(), appStem) {
				full := filepath.Join(macosDir, entry.Name())
				return entry.Name(), full
			}
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			full := filepath.Join(macosDir, entry.Name())
			if info, statErr := os.Stat(full); statErr == nil && info.Mode()&0111 != 0 {
				return entry.Name(), full
			}
		}
	}
	return strings.TrimSuffix(filepath.Base(selected), filepath.Ext(selected)), selected
}

func (a *App) selectProgramFile() {
	if a.busy {
		return
	}
	a.busy = true
	go func() {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
			Parent: a.win,
			Title:  "选择要分流的程序",
			Filters: []mygo.FileFilter{
				{Name: "macOS 应用或可执行程序", Extensions: []string{"app", "*"}},
			},
		})
		finish := func() {
			a.busy = false
			if err != nil {
				a.status = "选择程序失败：" + err.Error()
				return
			}
			if len(paths) == 0 {
				return
			}
			proc, full := resolveDarwinBundleExecutable(paths[0])
			a.setProgramSelection(WindowProgram{Process: proc, Path: full})
		}
		if a.win != nil {
			a.win.Update(finish)
		} else {
			finish()
		}
	}()
}
