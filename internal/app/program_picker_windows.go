package app

import (
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"unsafe"

	"github.com/egoist/mygo"
	"golang.org/x/sys/windows"
)

// listRunningPrograms 包含后台进程；无法读取路径的受保护进程仍可按名称选择。
func listRunningPrograms() ([]WindowProgram, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snapshot)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	err = windows.Process32First(snapshot, &entry)
	seen := map[string]bool{}
	var programs []WindowProgram
	for err == nil {
		name := windows.UTF16ToString(entry.ExeFile[:])
		if entry.ProcessID != 0 && strings.HasSuffix(strings.ToLower(name), ".exe") {
			path, _ := processImagePath(entry.ProcessID)
			key := strings.ToLower(path)
			if key == "" {
				key = strings.ToLower(name)
			}
			if !seen[key] {
				seen[key] = true
				programs = append(programs, WindowProgram{Process: name, Path: path})
			}
		}
		err = windows.Process32Next(snapshot, &entry)
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil, err
	}
	sort.Slice(programs, func(i, j int) bool {
		return strings.ToLower(programChoiceLabel(programs[i])) < strings.ToLower(programChoiceLabel(programs[j]))
	})
	return programs, nil
}

func programChoiceLabel(program WindowProgram) string {
	if program.Path != "" {
		return program.Process + " · " + program.Path
	}
	return program.Process + " · 路径不可读取（按名称匹配）"
}

func (a *App) selectProgramFile() {
	if a.busy {
		return
	}
	a.busy = true
	go func() {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{Parent: a.win, Title: "选择要分流的程序", Filters: []mygo.FileFilter{{Name: "Windows 可执行程序", Extensions: []string{"exe"}}}})
		finish := func() {
			a.busy = false
			if err != nil {
				a.status = "选择程序失败：" + err.Error()
				return
			}
			if len(paths) == 0 {
				return
			}
			if !strings.EqualFold(filepath.Ext(paths[0]), ".exe") {
				a.status = "请选择 .exe 可执行程序"
				return
			}
			a.setProgramSelection(WindowProgram{Process: filepath.Base(paths[0]), Path: paths[0]})
		}
		if a.win != nil {
			a.win.Update(finish)
		} else {
			finish()
		}
	}()
}

func (a *App) setProgramSelection(program WindowProgram) {
	a.programProcess, a.programPath = program.Process, program.Path
	a.programSHA256, a.programPublisher = "", ""
	a.ruleFormNotice = ""
	if program.Path == "" {
		a.status = fmt.Sprintf("已选择 %s：按程序名称匹配所有同名进程", program.Process)
	} else {
		a.status = "已选择程序：按完整路径匹配；清空路径可改为按名称匹配"
	}
}
