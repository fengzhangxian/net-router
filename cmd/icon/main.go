// Icon compiles the project's vector logo into the Windows and tray PNG assets.
package main

import (
	"github.com/egoist/mygo/ui"
	"image/png"
	"os"
)

func main() {
	raw, err := os.ReadFile("assets/logo.svg")
	if err != nil {
		panic(err)
	}
	logo, err := ui.ParseSVG(raw)
	if err != nil {
		panic(err)
	}
	for name, size := range map[string]int{"assets/icon.png": 1024, "assets/tray.png": 32} {
		tester := ui.NewTester(func(c *ui.Context) {
			theme := *ui.DarkTheme()
			theme.Background = ui.RGBA(0, 0, 0, 0)
			c.SetTheme(&theme)
			ui.Image(c, logo).Fill()
		}, size, size)
		f, err := os.Create(name)
		if err != nil {
			panic(err)
		}
		if err = png.Encode(f, tester.Image()); err != nil {
			f.Close()
			panic(err)
		}
		if err = f.Close(); err != nil {
			panic(err)
		}
	}
}
