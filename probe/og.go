package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	ogWidth          = 1200
	ogHeight         = 630
	ogCacheTTL       = 1 * time.Hour
	ogDiskMaxFiles   = 2000
	defaultOGDir     = "/data/og-cache"
	fallbackOGDir    = "/tmp/pqcheck-og-cache"
)

// 5x7 crisp bitmap font (zero external dependencies). Each glyph has 7 rows of 5 bits (MSB left).
var font5x7 = map[rune][7]uint8{
	' ': {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
	'0': {0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E},
	'1': {0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E},
	'2': {0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F},
	'3': {0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E},
	'4': {0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02},
	'5': {0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E},
	'6': {0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E},
	'7': {0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08},
	'8': {0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E},
	'9': {0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C},
	'A': {0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11},
	'B': {0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E},
	'C': {0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E},
	'D': {0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C},
	'E': {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F},
	'F': {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10},
	'G': {0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F},
	'H': {0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11},
	'I': {0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E},
	'J': {0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C},
	'K': {0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11},
	'L': {0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F},
	'M': {0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11},
	'N': {0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11},
	'O': {0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E},
	'P': {0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10},
	'Q': {0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D},
	'R': {0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11},
	'S': {0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E},
	'T': {0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04},
	'U': {0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E},
	'V': {0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04},
	'W': {0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11},
	'X': {0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11},
	'Y': {0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04},
	'Z': {0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F},
	'a': {0x00, 0x00, 0x0E, 0x01, 0x0F, 0x11, 0x0F},
	'b': {0x10, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x1E},
	'c': {0x00, 0x00, 0x0E, 0x10, 0x10, 0x11, 0x0E},
	'd': {0x01, 0x01, 0x0F, 0x11, 0x11, 0x11, 0x0F},
	'e': {0x00, 0x00, 0x0E, 0x11, 0x1F, 0x10, 0x0E},
	'f': {0x06, 0x08, 0x1E, 0x08, 0x08, 0x08, 0x08},
	'g': {0x00, 0x00, 0x0F, 0x11, 0x0F, 0x01, 0x0E},
	'h': {0x10, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x11},
	'i': {0x04, 0x00, 0x0C, 0x04, 0x04, 0x04, 0x0E},
	'j': {0x02, 0x00, 0x06, 0x02, 0x02, 0x12, 0x0C},
	'k': {0x10, 0x10, 0x12, 0x14, 0x18, 0x14, 0x12},
	'l': {0x0C, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E},
	'm': {0x00, 0x00, 0x1A, 0x15, 0x15, 0x11, 0x11},
	'n': {0x00, 0x00, 0x1E, 0x11, 0x11, 0x11, 0x11},
	'o': {0x00, 0x00, 0x0E, 0x11, 0x11, 0x11, 0x0E},
	'p': {0x00, 0x00, 0x1E, 0x11, 0x1E, 0x10, 0x10},
	'q': {0x00, 0x00, 0x0F, 0x11, 0x0F, 0x01, 0x01},
	'r': {0x00, 0x00, 0x16, 0x19, 0x10, 0x10, 0x10},
	's': {0x00, 0x00, 0x0F, 0x10, 0x0E, 0x01, 0x1E},
	't': {0x08, 0x08, 0x1E, 0x08, 0x08, 0x09, 0x06},
	'u': {0x00, 0x00, 0x11, 0x11, 0x11, 0x13, 0x0D},
	'v': {0x00, 0x00, 0x11, 0x11, 0x11, 0x0A, 0x04},
	'w': {0x00, 0x00, 0x11, 0x11, 0x15, 0x15, 0x0A},
	'x': {0x00, 0x00, 0x11, 0x0A, 0x04, 0x0A, 0x11},
	'y': {0x00, 0x00, 0x11, 0x11, 0x0F, 0x01, 0x0E},
	'z': {0x00, 0x00, 0x1F, 0x02, 0x04, 0x08, 0x1F},
	'-': {0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00},
	'+': {0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00},
	'.': {0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C},
	',': {0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x08},
	':': {0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00},
	'/': {0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10},
	'(': {0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02},
	')': {0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08},
	'_': {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F},
	'!': {0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04},
	'?': {0x0E, 0x11, 0x01, 0x06, 0x04, 0x00, 0x04},
	'&': {0x0C, 0x12, 0x14, 0x08, 0x15, 0x12, 0x0D},
	'%': {0x19, 0x1A, 0x02, 0x04, 0x08, 0x0B, 0x13},
	'·': {0x00, 0x00, 0x00, 0x0C, 0x0C, 0x00, 0x00},
	'|': {0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04},
	'>': {0x10, 0x08, 0x04, 0x02, 0x04, 0x08, 0x10},
	'<': {0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02},
	'=': {0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00},
}

func resolveOGCacheDir() string {
	if env := strings.TrimSpace(os.Getenv("PQCHECK_OG_CACHE_DIR")); env != "" {
		if err := os.MkdirAll(env, 0o755); err == nil {
			return env
		}
	}
	if st, err := os.Stat("/data"); err == nil && st.IsDir() {
		if err := os.MkdirAll(defaultOGDir, 0o755); err == nil {
			return defaultOGDir
		}
	}
	_ = os.MkdirAll(fallbackOGDir, 0o755)
	return fallbackOGDir
}

func gradeColors(grade string) (accent, bgTint color.RGBA) {
	switch grade {
	case "A":
		return color.RGBA{0x10, 0xB9, 0x81, 0xFF}, color.RGBA{0x0D, 0x29, 0x20, 0xFF}
	case "A-":
		return color.RGBA{0x34, 0xD3, 0x99, 0xFF}, color.RGBA{0x0F, 0x28, 0x22, 0xFF}
	case "B":
		return color.RGBA{0x38, 0xBD, 0xF8, 0xFF}, color.RGBA{0x0E, 0x23, 0x33, 0xFF}
	case "C":
		return color.RGBA{0xF5, 0x9E, 0x0B, 0xFF}, color.RGBA{0x2B, 0x20, 0x0B, 0xFF}
	case "D":
		return color.RGBA{0xF9, 0x73, 0x16, 0xFF}, color.RGBA{0x2E, 0x19, 0x0D, 0xFF}
	default:
		return color.RGBA{0xEF, 0x44, 0x44, 0xFF}, color.RGBA{0x2D, 0x12, 0x15, 0xFF}
	}
}

func fillRect(img *image.RGBA, x, y, w, h int, c color.RGBA) {
	if w <= 0 || h <= 0 {
		return
	}
	draw.Draw(img, image.Rect(x, y, x+w, y+h), &image.Uniform{C: c}, image.Point{}, draw.Src)
}

func strokeRect(img *image.RGBA, x, y, w, h, thickness int, c color.RGBA) {
	fillRect(img, x, y, w, thickness, c)
	fillRect(img, x, y+h-thickness, w, thickness, c)
	fillRect(img, x, y, thickness, h, c)
	fillRect(img, x+w-thickness, y, thickness, h, c)
}

func measureTextWidth(s string, scale int) int {
	n := len([]rune(s))
	if n == 0 {
		return 0
	}
	return n*(6*scale) - scale
}

func drawText(img *image.RGBA, x, y int, s string, scale int, c color.RGBA) {
	cx := x
	for _, r := range s {
		glyph, ok := font5x7[r]
		if !ok {
			if r >= 'a' && r <= 'z' {
				glyph = font5x7[r-'a'+'A']
			} else {
				glyph = font5x7[' ']
			}
		}
		for row := 0; row < 7; row++ {
			bits := glyph[row]
			for col := 0; col < 5; col++ {
				if (bits>>(4-col))&1 == 1 {
					fillRect(img, cx+col*scale, y+row*scale, scale, scale, c)
				}
			}
		}
		cx += 6 * scale
	}
}

func drawPill(img *image.RGBA, x, y int, text string, scale int, textCol, bgCol, borderCol color.RGBA) int {
	padX := 14
	padY := 8
	tw := measureTextWidth(text, scale)
	th := 7 * scale
	w := tw + padX*2
	h := th + padY*2
	fillRect(img, x, y, w, h, bgCol)
	strokeRect(img, x, y, w, h, 2, borderCol)
	drawText(img, x+padX, y+padY, text, scale, textCol)
	return w
}

func truncateChars(s string, maxChars int) string {
	r := []rune(s)
	if len(r) <= maxChars {
		return s
	}
	if maxChars <= 3 {
		return string(r[:maxChars])
	}
	return string(r[:maxChars-3]) + "..."
}

// RenderScorecardPNG generates a crisp 1200x630 dark editorial OG PNG card for res.
func RenderScorecardPNG(res PqcEndpointResult, publicOrigin string) ([]byte, error) {
	img := image.NewRGBA(image.Rect(0, 0, ogWidth, ogHeight))

	bgDark := color.RGBA{0x0E, 0x0F, 0x11, 0xFF}
	cardBg := color.RGBA{0x15, 0x18, 0x1E, 0xFF}
	borderCol := color.RGBA{0x26, 0x2B, 0x35, 0xFF}
	white := color.RGBA{0xF8, 0xFA, 0xFC, 0xFF}
	slateLight := color.RGBA{0xCB, 0xD5, 0xE1, 0xFF}
	slateMuted := color.RGBA{0x8B, 0x95, 0xA5, 0xFF}
	emerald := color.RGBA{0x10, 0xB9, 0x81, 0xFF}
	amber := color.RGBA{0xF5, 0x9E, 0x0B, 0xFF}
	orange := color.RGBA{0xF9, 0x73, 0x16, 0xFF}
	red := color.RGBA{0xEF, 0x44, 0x44, 0xFF}

	accent, accentBg := gradeColors(res.Grade)

	// Base canvas & top grade bar
	fillRect(img, 0, 0, ogWidth, ogHeight, bgDark)
	fillRect(img, 0, 0, ogWidth, 8, accent)
	strokeRect(img, 0, 0, ogWidth, ogHeight, 2, borderCol)

	// Header row
	drawText(img, 56, 36, "PQCHECK", 4, white)
	fillRect(img, 244, 44, 10, 10, accent)
	drawText(img, 270, 42, "POST-QUANTUM TLS & SSH AUDIT", 2, slateMuted)
	pillText := "DEC 2 NSA RUBRIC"
	pillW := measureTextWidth(pillText, 2) + 28
	drawPill(img, ogWidth-56-pillW, 34, pillText, 2, slateLight, cardBg, borderCol)

	// Hero domain headline (auto-scale to prevent overflow)
	domainScale := 6
	if len(res.Domain) > 19 {
		domainScale = 5
	}
	if len(res.Domain) > 25 {
		domainScale = 4
	}
	drawText(img, 56, 114, truncateChars(res.Domain, 32), domainScale, white)

	// Status subtitle
	statusLine := "HYBRID PQ KEY EXCHANGE LIVE"
	statusCol := emerald
	if !res.Tls.Reachable {
		statusLine = "ENDPOINT UNREACHABLE ON PORT 443"
		statusCol = red
	} else if res.Tls.TlsVersion != "TLS 1.3" {
		statusLine = fmt.Sprintf("LEGACY %s · NO HYBRID PQ KEX", strings.ToUpper(res.Tls.TlsVersion))
		statusCol = red
	} else if !res.Tls.HybridPqSupported {
		statusLine = "CLASSICAL TLS 1.3 ONLY · HNDL EXPOSED"
		statusCol = orange
	} else if res.Tls.LeafNsa256EccFlag {
		statusLine = "HYBRID PQ LIVE · DEC 2 NSA 256-BIT ECC LEAF"
		statusCol = amber
	} else if res.Tls.LeafRsa2048Legacy || IsLegacyRsa2048(res.Tls.LeafCertAlgorithm, res.Tls.LeafCertKeyBits) {
		statusLine = "HYBRID PQ LIVE · RSA 2048 LEGACY INTERIM"
		statusCol = accent
	}
	drawText(img, 56, 178, statusLine, 3, statusCol)

	// Context badges row (y=226)
	bx := 56
	if res.Tls.LeafNsa256EccFlag {
		w := drawPill(img, bx, 224, "NSA 256-BIT ECC FLAG", 2, amber, color.RGBA{0x2B, 0x20, 0x0B, 0xFF}, amber)
		bx += w + 14
	} else if res.Tls.LeafNsaInterimSafe {
		w := drawPill(img, bx, 224, "CNSA 2.0 INTERIM LEAF", 2, emerald, color.RGBA{0x0D, 0x29, 0x20, 0xFF}, emerald)
		bx += w + 14
	} else if res.Tls.LeafRsa2048Legacy || IsLegacyRsa2048(res.Tls.LeafCertAlgorithm, res.Tls.LeafCertKeyBits) {
		w := drawPill(img, bx, 224, "RSA 2048 LEGACY (A- CAP)", 2, slateLight, cardBg, borderCol)
		bx += w + 14
	}
	if res.Tls.MiddleboxPqDrop {
		w := drawPill(img, bx, 224, "MIDDLEBOX PQ DROP", 2, orange, color.RGBA{0x2E, 0x19, 0x0D, 0xFF}, orange)
		bx += w + 14
	}
	if res.Ssh != nil && res.Ssh.Reachable && res.Ssh.HybridPqKex != nil && !res.Tls.HybridPqSupported {
		drawPill(img, bx, 224, "SSH PQ / HTTPS CLASSICAL SPLIT", 2, orange, color.RGBA{0x2E, 0x19, 0x0D, 0xFF}, orange)
	}

	// Right-aligned Grade Badge box
	gradeBoxX, gradeBoxY, gradeBoxW, gradeBoxH := 934, 102, 210, 176
	fillRect(img, gradeBoxX, gradeBoxY, gradeBoxW, gradeBoxH, accentBg)
	strokeRect(img, gradeBoxX, gradeBoxY, gradeBoxW, gradeBoxH, 3, accent)
	gradeScale := 12
	if len(res.Grade) > 1 {
		gradeScale = 10
	}
	gw := measureTextWidth(res.Grade, gradeScale)
	drawText(img, gradeBoxX+(gradeBoxW-gw)/2, gradeBoxY+24, res.Grade, gradeScale, accent)
	scoreStr := fmt.Sprintf("%d / 100", res.Score)
	sw := measureTextWidth(scoreStr, 3)
	drawText(img, gradeBoxX+(gradeBoxW-sw)/2, gradeBoxY+130, scoreStr, 3, white)

	// 3-Column Metrics Cards (y=316..502)
	cardY, cardH, cardW, gap := 316, 186, 344, 28

	// Card 1: TLS KEX
	c1x := 56
	fillRect(img, c1x, cardY, cardW, cardH, cardBg)
	strokeRect(img, c1x, cardY, cardW, cardH, 2, borderCol)
	drawText(img, c1x+24, cardY+24, "TLS KEY EXCHANGE", 2, slateMuted)
	kexVal := truncateChars(res.Tls.NegotiatedGroup, 16)
	kexCol := emerald
	kexSub := res.Tls.TlsVersion + " · Hybrid ML-KEM"
	if !res.Tls.HybridPqSupported {
		kexCol = orange
		kexSub = res.Tls.TlsVersion + " · Classical Only"
		if res.Tls.TlsVersion != "TLS 1.3" {
			kexCol = red
			kexSub = res.Tls.TlsVersion + " · Upgrade to 1.3"
		}
	}
	drawText(img, c1x+24, cardY+68, kexVal, 3, kexCol)
	drawText(img, c1x+24, cardY+124, truncateChars(kexSub, 24), 2, slateLight)

	// Card 2: Leaf Certificate
	c2x := c1x + cardW + gap
	fillRect(img, c2x, cardY, cardW, cardH, cardBg)
	strokeRect(img, c2x, cardY, cardW, cardH, 2, borderCol)
	drawText(img, c2x+24, cardY+24, "LEAF CERTIFICATE", 2, slateMuted)
	certCol := white
	certSub := "NSA Interim Stopgap"
	if res.Tls.LeafNsa256EccFlag {
		certCol = amber
		certSub = "Dec 2 256-bit ECC Flag"
	} else if res.Tls.LeafNsaInterimSafe {
		certCol = emerald
		certSub = "CNSA 2.0 Interim Safe"
	} else if res.Tls.LeafRsa2048Legacy || IsLegacyRsa2048(res.Tls.LeafCertAlgorithm, res.Tls.LeafCertKeyBits) {
		certCol = slateLight
		certSub = "Legacy Interim (<3072)"
	}
	drawText(img, c2x+24, cardY+68, truncateChars(res.Tls.LeafCertAlgorithm, 16), 3, certCol)
	drawText(img, c2x+24, cardY+124, truncateChars(certSub, 24), 2, slateLight)

	// Card 3: Edge & SSH / Protocol
	c3x := c2x + cardW + gap
	fillRect(img, c3x, cardY, cardW, cardH, cardBg)
	strokeRect(img, c3x, cardY, cardW, cardH, 2, borderCol)
	drawText(img, c3x+24, cardY+24, "EDGE & TRANSPORT", 2, slateMuted)
	drawText(img, c3x+24, cardY+68, truncateChars(res.Tls.EdgeProvider, 16), 3, white)
	edgeSub := "HSTS Enabled"
	if !res.Tls.HstsPresent {
		edgeSub = "HSTS Header Missing"
	}
	if res.Ssh != nil && res.Ssh.Reachable {
		if res.Ssh.HybridPqKex != nil {
			edgeSub = "SSH: mlkem768x25519"
		} else {
			edgeSub = "SSH: Classical KEX"
		}
	} else if res.Tls.MiddleboxPqDrop {
		edgeSub = "Middlebox Dropped PQ"
	}
	drawText(img, c3x+24, cardY+124, truncateChars(edgeSub, 24), 2, slateLight)

	// Footer divider & live URL
	fillRect(img, 56, 540, ogWidth-112, 2, borderCol)
	cleanHost := strings.TrimPrefix(strings.TrimPrefix(publicOrigin, "https://"), "http://")
	cleanHost = strings.TrimSuffix(cleanHost, "/")
	if cleanHost == "" {
		cleanHost = "pqcheck.vercel.app"
	}
	footerLeft := truncateChars(fmt.Sprintf("%s/r/%s", cleanHost, res.Domain), 52)
	drawText(img, 56, 568, footerLeft, 2, slateLight)

	scanDate := res.ScannedAt
	if len(scanDate) >= 10 {
		scanDate = scanDate[:10]
	} else {
		scanDate = time.Now().UTC().Format("2006-01-02")
	}
	footerRight := fmt.Sprintf("LIVE PROBE · %s UTC", scanDate)
	rw := measureTextWidth(footerRight, 2)
	drawText(img, ogWidth-56-rw, 568, footerRight, 2, slateMuted)

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func ogCacheFilename(res PqcEndpointResult, origin string) string {
	sshSplit := res.Ssh != nil && res.Ssh.Reachable && res.Ssh.HybridPqKex != nil && !res.Tls.HybridPqSupported
	sig := fmt.Sprintf("%s|%s|%s|%d|%s|%s|%s|%t|%t|%t|%t|%s",
		origin, res.Domain, res.Grade, res.Score, res.Tls.TlsVersion, res.Tls.NegotiatedGroup,
		res.Tls.LeafCertAlgorithm, res.Tls.LeafNsa256EccFlag, res.Tls.LeafNsaInterimSafe,
		res.Tls.MiddleboxPqDrop, sshSplit, res.Tls.EdgeProvider,
	)
	sum := sha256.Sum256([]byte(sig))
	safeDomain := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '.' {
			return r
		}
		return '_'
	}, res.Domain)
	return fmt.Sprintf("%s-%s.png", safeDomain, hex.EncodeToString(sum[:6]))
}

func (s *ProbeServer) getOrRenderOGPNG(res PqcEndpointResult, origin string) ([]byte, error) {
	cacheDir := s.ogCacheDir
	if cacheDir != "" {
		fname := ogCacheFilename(res, origin)
		fpath := filepath.Join(cacheDir, fname)
		if info, err := os.Stat(fpath); err == nil && time.Since(info.ModTime()) < ogCacheTTL {
			if raw, rerr := os.ReadFile(fpath); rerr == nil && len(raw) > 0 {
				return raw, nil
			}
		}

		pngBytes, err := RenderScorecardPNG(res, origin)
		if err != nil {
			return nil, err
		}

		// Best-effort atomic disk cache write
		tmpPath := fmt.Sprintf("%s.tmp.%d", fpath, time.Now().UnixNano())
		if werr := os.WriteFile(tmpPath, pngBytes, 0o644); werr == nil {
			_ = os.Rename(tmpPath, fpath)
		}
		return pngBytes, nil
	}
	return RenderScorecardPNG(res, origin)
}

func (s *ProbeServer) handleOG(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		writeJSON(w, http.StatusNoContent, nil)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	var rawDomain string
	if strings.HasPrefix(r.URL.Path, "/og/") {
		rawDomain = strings.TrimPrefix(r.URL.Path, "/og/")
		rawDomain = strings.TrimSuffix(rawDomain, ".png")
	} else {
		rawDomain = r.URL.Query().Get("domain")
	}

	domain, err := NormalizeAndValidateDomain(rawDomain)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	res, status, err := s.resolveEndpointForCard(r.Context(), r, domain)
	if err != nil {
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}

	pngBytes, err := s.getOrRenderOGPNG(res, s.publicOriginForRequest(r))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to render OG image"})
		return
	}

	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=3600, s-maxage=3600")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(pngBytes)
	}
}
