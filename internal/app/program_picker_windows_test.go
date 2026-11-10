package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProgramPickerRetainsPathAndClearsOldVerification(t *testing.T) {
	a := &App{programSHA256: "old-hash", programPublisher: "old-publisher"}
	program := WindowProgram{Process: "tool.exe", Path: `C:\Tools\tool.exe`}
	a.setProgramSelection(program)
	if a.programPath != program.Path || a.programProcess != program.Process {
		t.Fatal("selected program identity lost")
	}
	if a.programSHA256 != "" || a.programPublisher != "" {
		t.Fatal("old executable validation leaked to new selection")
	}
	a.setProgramSelection(WindowProgram{Process: "protected.exe"})
	if a.programPath != "" || !strings.Contains(a.status, "同名进程") {
		t.Fatal("unreadable path must explicitly use process-name matching")
	}
}

func TestRunningProgramPickerIncludesCurrentExecutable(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	programs, err := listRunningPrograms()
	if err != nil {
		t.Fatal(err)
	}
	for _, program := range programs {
		if strings.EqualFold(program.Path, executable) {
			if !strings.EqualFold(program.Process, filepath.Base(executable)) {
				t.Fatal("incorrect executable name")
			}
			return
		}
	}
	t.Fatal("running test executable missing from process picker")
}
