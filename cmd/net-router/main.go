package main

import "net-router/internal/app"

// The executable carries its own Windows resources: icon, version information
// and a manifest that requests administrator rights at every start. MyGo uses
// the .syso of the main package when one exists, so it must be regenerated
// whenever the icon or the version in mygo.json changes.
//go:generate go run ../../cmd/winres

func main() { app.Run() }
