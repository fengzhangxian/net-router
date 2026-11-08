package app

import (
	"fmt"
	"testing"
)

func TestStartupTaskStateMatchesExecutableAndDataDir(t *testing.T) {
	startup := WindowsStartup{
		Executable: `D:\Apps\Net Router.exe`,
		DataDir:    `C:\NetRouterData`,
	}
	raw := []byte(fmt.Sprintf(`
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Settings><Enabled>true</Enabled></Settings>
  <Actions Context="Author">
    <Exec>
      <Command>%s</Command>
      <Arguments>--tray --auto-apply --data-dir %s</Arguments>
      <WorkingDirectory>%s</WorkingDirectory>
    </Exec>
  </Actions>
</Task>`, startup.Executable, startup.DataDir, `D:\Apps`))

	enabled, matches, err := startupTaskStateXML(raw, startup)
	if err != nil {
		t.Fatal(err)
	}
	if !enabled || !matches {
		t.Fatalf("current task not recognized: enabled=%t matches=%t", enabled, matches)
	}

	other := startup
	other.Executable = `D:\Other\Net Router.exe`
	_, matches, err = startupTaskStateXML(raw, other)
	if err != nil {
		t.Fatal(err)
	}
	if matches {
		t.Fatal("task using another executable was reported as current")
	}
}
