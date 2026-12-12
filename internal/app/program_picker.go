package app

import "fmt"

type WindowProgram struct {
	Title   string
	Process string
	Path    string
}

func programChoiceLabel(program WindowProgram) string {
	if program.Path != "" {
		return program.Process + " · " + program.Path
	}
	return program.Process + " · 路径不可读取（按名称匹配）"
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
