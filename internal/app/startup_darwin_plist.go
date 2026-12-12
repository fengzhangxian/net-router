package app

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"strings"
)

const darwinLaunchAgentLabel = "local.netrouter.desktop"

func escapePlistXML(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

// renderDarwinLaunchAgentPlist generates a valid macOS LaunchAgent plist XML
// for login autostart (--tray --data-dir <dataDir>).
func renderDarwinLaunchAgentPlist(executable, dataDir string) ([]byte, error) {
	if strings.TrimSpace(executable) == "" {
		return nil, fmt.Errorf("缺少程序路径")
	}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString(`<plist version="1.0">` + "\n<dict>\n")
	b.WriteString("\t<key>Label</key>\n\t<string>" + escapePlistXML(darwinLaunchAgentLabel) + "</string>\n")
	b.WriteString("\t<key>ProgramArguments</key>\n\t<array>\n")
	b.WriteString("\t\t<string>" + escapePlistXML(executable) + "</string>\n")
	b.WriteString("\t\t<string>--tray</string>\n")
	if strings.TrimSpace(dataDir) != "" {
		b.WriteString("\t\t<string>--data-dir</string>\n")
		b.WriteString("\t\t<string>" + escapePlistXML(dataDir) + "</string>\n")
	}
	b.WriteString("\t</array>\n")
	b.WriteString("\t<key>RunAtLoad</key>\n\t<true/>\n")
	b.WriteString("\t<key>ProcessType</key>\n\t<string>Interactive</string>\n")
	b.WriteString("</dict>\n</plist>\n")
	return []byte(b.String()), nil
}

func darwinLaunchAgentMatches(raw []byte, executable, dataDir string) bool {
	text := string(raw)
	if !strings.Contains(text, "<string>"+escapePlistXML(darwinLaunchAgentLabel)+"</string>") {
		return false
	}
	if executable != "" && !strings.Contains(text, "<string>"+escapePlistXML(executable)+"</string>") {
		return false
	}
	if dataDir != "" && !strings.Contains(text, "<string>"+escapePlistXML(dataDir)+"</string>") {
		return false
	}
	return true
}
