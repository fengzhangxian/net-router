package main

import (
	_ "embed"
	"github.com/egoist/mygo/ui"
)

//go:embed assets/logo.svg
var logoSVG []byte

//go:embed assets/icon.png
var iconPNG []byte

//go:embed assets/tray.png
var trayPNG []byte

var logo = ui.MustParseSVG(logoSVG)
