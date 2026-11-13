package app

import (
	"math"
	"strconv"
	"time"

	"github.com/egoist/mygo/ui"
)

// drawTopologyLane paints one live flow as a four-stage route diagram. The
// moving beads are driven from Painter.Now, so the page can repaint without
// rebuilding the view on every frame.
func drawTopologyLane(p *ui.Painter, r ui.Rect, row TopologyRow, index int) {
	const (
		pad       = float32(14)
		boxHeight = float32(60)
		gap       = float32(28)
	)
	p.Fill(r, panel, 10)
	p.Stroke(r, line, 10, 1)
	p.Fill(ui.Rect{X: r.X, Y: r.Y + 10, W: 4, H: r.H - 20}, teal, 2)

	// The page reserves 84 DIP per lane. Stack labels within that height when
	// four side-by-side nodes would squeeze names into unreadable fragments.
	if r.W < 900 {
		drawCompactTopologyLane(p, r, row)
		return
	}

	innerX := r.X + pad
	innerW := r.W - pad*2
	usableW := innerW - gap*3
	leftW := usableW * 0.20
	ruleW := usableW * 0.24
	routeW := usableW * 0.28
	rightW := usableW - leftW - ruleW - routeW

	y := r.Y + (r.H-boxHeight)/2
	left := ui.Rect{X: innerX, Y: y, W: leftW, H: boxHeight}
	ruleBox := ui.Rect{X: left.X + left.W + gap, Y: y, W: ruleW, H: boxHeight}
	routeBox := ui.Rect{X: ruleBox.X + ruleBox.W + gap, Y: y, W: routeW, H: boxHeight}
	right := ui.Rect{X: routeBox.X + routeBox.W + gap, Y: y, W: rightW, H: boxHeight}

	p.Fill(left, raised, 8)
	p.Stroke(left, line, 8, 1)
	p.Fill(ruleBox, raised, 8)
	p.Stroke(ruleBox, line, 8, 1)
	p.Fill(routeBox, teal.Alpha(0.13).Over(raised), 8)
	p.Stroke(routeBox, teal.Alpha(0.28), 8, 1)
	p.Fill(right, raised, 8)
	p.Stroke(right, line, 8, 1)

	phase := flowPhase(p.Now(), index)
	drawFlowConnector(p, left.X+left.W, ruleBox.X, y+boxHeight/2, phase, teal, true)
	drawFlowConnector(p, ruleBox.X+ruleBox.W, routeBox.X, y+boxHeight/2, phase+0.28, blue, true)
	drawFlowConnector(p, routeBox.X+routeBox.W, right.X, y+boxHeight/2, phase+0.56, teal, true)

	statusPulse := 0.55 + 0.45*float32((math.Sin(float64(phase)*math.Pi*2)+1)/2)
	p.Fill(ui.Rect{X: left.X + 11, Y: left.Y + 11, W: 8, H: 8}, mixColor(teal, ink, 1-statusPulse), 4)
	p.Text(left.X+26, left.Y+8, "程序", 10, muted)
	p.Text(left.X+11, left.Y+24, truncateCanvas(row.Process, 20), 13, ink)
	flowText := stringsUpper(row.Network) + " · 活动连接"
	if row.Count > 1 {
		flowText += " ×" + strconv.Itoa(row.Count)
	}
	p.Text(left.X+11, left.Y+44, flowText, 9, muted)

	p.Text(ruleBox.X+11, ruleBox.Y+9, "分流规则", 10, muted)
	p.Text(ruleBox.X+11, ruleBox.Y+26, truncateCanvas(row.Rule, 30), 12, ink)
	p.Text(ruleBox.X+11, ruleBox.Y+44, "匹配策略", 9, muted)

	p.Text(routeBox.X+11, routeBox.Y+9, "线路 / 出口网卡", 10, teal)
	p.Text(routeBox.X+11, routeBox.Y+25, truncateCanvas(row.Route, 28), 12, ink)
	p.Text(routeBox.X+11, routeBox.Y+44, truncateCanvas(row.Egress, 28), 9, blue)

	p.Text(right.X+11, right.Y+9, "请求目标", 10, muted)
	p.Text(right.X+11, right.Y+26, truncateCanvas(row.Destination, 28), 12, ink)
	p.Text(right.X+11, right.Y+45, "实时流向", 9, blue)

	p.AnimationFrameRate(30)
}

// fitTopologyLabel uses measured glyph widths, including mixed CJK and Latin.
func fitTopologyLabel(p *ui.Painter, value string, width, size float32) string {
	measure := func(s string) float32 {
		w, _ := p.MeasureText(100000, ui.Span{Text: s, Size: size})
		return w
	}
	if measure(value) <= width {
		return value
	}
	runes := []rune(value)
	lo, hi := 0, len(runes)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if measure(string(runes[:mid])+"…") <= width {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return string(runes[:lo]) + "…"
}

func drawCompactTopologyLane(p *ui.Painter, r ui.Rect, row TopologyRow) {
	labels := []struct{ title, value string }{
		{"程序", row.Process + " · " + stringsUpper(row.Network)},
		{"规则", row.Rule},
		{"出口", row.Route + " · " + row.Egress},
		{"目标", row.Destination},
	}
	for i, label := range labels {
		y := r.Y + 7 + float32(i)*18
		p.Text(r.X+14, y, label.title, 11, teal)
		p.Text(r.X+50, y, fitTopologyLabel(p, label.value, max32(0, r.W-64), 11), 11, ink)
		if i < len(labels)-1 {
			p.Line(r.X+8, y+8, r.X+8, y+23, 1, line)
		}
	}
}

func flowPhase(now time.Time, index int) float32 {
	const cycle = 3 * time.Second
	ns := now.UnixNano() % int64(cycle)
	phase := float32(ns) / float32(cycle)
	phase += float32(index%7) * 0.11
	if phase >= 1 {
		phase -= 1
	}
	return phase
}

func drawFlowConnector(p *ui.Painter, x0, x1, y, phase float32, color ui.Color, arrow bool) {
	if x1 <= x0+4 {
		return
	}
	p.Line(x0, y, x1, y, 2, line)
	inner0, inner1 := x0+5, x1-7
	for _, offset := range []float32{0, 0.5} {
		at := phase + offset
		if at >= 1 {
			at -= 1
		}
		x := inner0 + (inner1-inner0)*at
		p.Fill(ui.Rect{X: x - 4, Y: y - 4, W: 8, H: 8}, mixColor(color, panel, 0.58), 4)
		p.Fill(ui.Rect{X: x - 2, Y: y - 2, W: 4, H: 4}, color, 2)
	}
	if arrow {
		p.Line(x1-8, y-5, x1-1, y, 1.5, color)
		p.Line(x1-8, y+5, x1-1, y, 1.5, color)
	}
}

func mixColor(a, b ui.Color, amount float32) ui.Color {
	amount = min32(1, max32(0, amount))
	return ui.RGBA(
		uint8(float32(a.R)*(1-amount)+float32(b.R)*amount),
		uint8(float32(a.G)*(1-amount)+float32(b.G)*amount),
		uint8(float32(a.B)*(1-amount)+float32(b.B)*amount),
		(float32(a.A)*(1-amount)+float32(b.A)*amount)/255,
	)
}

func truncateCanvas(value string, limit int) string {
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	if limit < 2 {
		return string(runes[:limit])
	}
	return string(runes[:limit-1]) + "…"
}

func stringsUpper(value string) string {
	if value == "" {
		return "网络"
	}
	buf := []rune(value)
	for i, r := range buf {
		if r >= 'a' && r <= 'z' {
			buf[i] = r - ('a' - 'A')
		}
	}
	return string(buf)
}

func min32(a, b float32) float32 {
	if a < b {
		return a
	}
	return b
}

func max32(a, b float32) float32 {
	if a > b {
		return a
	}
	return b
}
