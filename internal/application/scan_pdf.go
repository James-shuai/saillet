package application

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode/utf16"

	"saillet/internal/domain"
)

type pdfLinkAnnot struct {
	rect [4]float64
	uri  string
}

type pdfPage struct {
	stream bytes.Buffer
	annots []pdfLinkAnnot
}

// GenerateScanReportPDF renders a structured, multi-page A4 PDF vulnerability scan report
// localized to either zh-CN (using built-in CID Type0 STSong-Light font for Chinese + Helvetica
// for ASCII) or en-US (native Helvetica). CVE IDs link directly to https://www.cve.org/CVERecord.
func GenerateScanReportPDF(report domain.ScanReport, summary *ImageScanSummary, repoFullPath, lang string) []byte {
	isZH := strings.HasPrefix(strings.ToLower(strings.TrimSpace(lang)), "zh")
	if summary == nil {
		summary = &ImageScanSummary{
			Engine:       report.ScannerVersion,
			ImageRef:     repoFullPath,
			Digest:       report.Digest,
			Architecture: report.Architecture,
			ScannedAt:    report.ScannedAt,
		}
	}

	var pages []*pdfPage
	cur := &pdfPage{}
	pages = append(pages, cur)
	y := 802.0

	newPage := func() {
		cur = &pdfPage{}
		pages = append(pages, cur)
		y = 790.0
	}

	// Header banner
	cur.drawRect(36, 754, 523, 56, 0.13, 0.16, 0.45)
	if isZH {
		cur.drawTextZH(52, 785, 16, 1, 1, 1, "Saillet 轻帆 · 容器镜像安全漏洞扫描报告")
		cur.drawTextASCII(52, 766, 9, 0.82, 0.86, 0.99, "Container Image Vulnerability & CVE Compliance Report (CVE.org / OSV.dev)")
	} else {
		cur.drawTextASCIIBold(52, 785, 16, 1, 1, 1, "Saillet Security · Container Image Vulnerability Report")
		cur.drawTextASCII(52, 766, 9, 0.82, 0.86, 0.99, "CVE.org / OSV.dev Advisory Analysis & Gate Assessment")
	}

	y = 730
	// Metadata box
	cur.drawStrokeRect(36, 634, 523, 98, 0.85, 0.88, 0.94)
	rowH := 15.0
	metaRows := [][2]string{
		{pickText(isZH, "镜像仓库", "Repository"), repoFullPath},
		{pickText(isZH, "标签 / 架构", "Tag / Arch"), fmt.Sprintf("%s  (%s)", firstNonEmpty(summary.Tag, "-"), firstNonEmpty(report.Architecture, "amd64"))},
		{pickText(isZH, "镜像 Digest", "Image Digest"), report.Digest},
		{pickText(isZH, "扫描引擎 / 情报源", "Engine / Source"), fmt.Sprintf("%s  |  %s", report.ScannerVersion, firstNonEmpty(summary.IntelSource, "builtin-cve"))},
		{pickText(isZH, "系统 / 软件包统计", "OS / Packages"), fmt.Sprintf("%s  |  %d packages (%d layers)", firstNonEmpty(summary.OSDistro, "unknown"), summary.PackageCount, summary.LayerCount)},
		{pickText(isZH, "扫描时间 (UTC)", "Scanned At"), report.ScannedAt.UTC().Format("2006-01-02 15:04:05 UTC")},
	}
	my := 714.0
	for _, mr := range metaRows {
		if isZH {
			cur.drawTextZH(48, my, 9.5, 0.35, 0.40, 0.50, mr[0]+":")
		} else {
			cur.drawTextASCIIBold(48, my, 9.5, 0.35, 0.40, 0.50, mr[0]+":")
		}
		cur.drawTextASCII(156, my, 9.2, 0.10, 0.12, 0.18, truncatePDFLine(mr[1], 74))
		my -= rowH
	}

	// Summary cards
	y = 576
	cardW := 123.0
	cards := []struct {
		label string
		count int
		r, g, b float64
	}{
		{pickText(isZH, "严重 CRITICAL", "CRITICAL"), report.CriticalCount, 0.80, 0.14, 0.18},
		{pickText(isZH, "高危 HIGH", "HIGH"), report.HighCount, 0.85, 0.42, 0.08},
		{pickText(isZH, "中危 MEDIUM", "MEDIUM"), report.MediumCount, 0.72, 0.53, 0.04},
		{pickText(isZH, "低危 LOW", "LOW"), report.LowCount, 0.22, 0.43, 0.72},
	}
	for i, c := range cards {
		cx := 36.0 + float64(i)*133.0
		cur.drawRect(cx, y, cardW, 44, 0.96, 0.97, 0.99)
		cur.drawStrokeRect(cx, y, cardW, 44, c.r, c.g, c.b)
		if isZH {
			cur.drawTextZH(cx+10, y+28, 9, c.r, c.g, c.b, c.label)
		} else {
			cur.drawTextASCIIBold(cx+10, y+28, 9, c.r, c.g, c.b, c.label)
		}
		cur.drawTextASCIIBold(cx+10, y+10, 16, c.r, c.g, c.b, fmt.Sprintf("%d", c.count))
	}

	// Gate status line
	y = 550
	gateTxt := pickText(isZH, "安全结论: 通过 (未检出严重/高危漏洞)", "Status: PASSED (No Critical/High vulnerabilities detected)")
	gr, gg, gb := 0.08, 0.50, 0.24
	if report.Status != "passed" {
		gateTxt = pickText(isZH, "安全结论: 未通过（检出需处理的高风险 CVE 漏洞）", "Status: FAILED (Actionable High/Critical CVEs found)")
		gr, gg, gb = 0.76, 0.14, 0.18
	}
	if isZH {
		cur.drawTextZH(36, y, 10.5, gr, gg, gb, gateTxt)
	} else {
		cur.drawTextASCIIBold(36, y, 10.5, gr, gg, gb, gateTxt)
	}

	// Findings header
	drawFindingsHeader := func(p *pdfPage, topY float64) float64 {
		p.drawRect(36, topY-18, 523, 20, 0.93, 0.95, 0.98)
		if isZH {
			p.drawTextZH(42, topY-12, 8.8, 0.22, 0.26, 0.36, "CVE 编号 / 级别")
			p.drawTextZH(162, topY-12, 8.8, 0.22, 0.26, 0.36, "组件 (已装 -> 修复)")
			p.drawTextZH(316, topY-12, 8.8, 0.22, 0.26, 0.36, "漏洞描述与修复建议（点击 CVE 可访问 cve.org）")
		} else {
			p.drawTextASCIIBold(42, topY-12, 8.8, 0.22, 0.26, 0.36, "CVE ID / Severity")
			p.drawTextASCIIBold(162, topY-12, 8.8, 0.22, 0.26, 0.36, "Package (Installed -> Fixed)")
			p.drawTextASCIIBold(316, topY-12, 8.8, 0.22, 0.26, 0.36, "Title & Remediation (CVE links to cve.org)")
		}
		return topY - 32
	}

	y = drawFindingsHeader(cur, 532)
	if len(summary.Vulnerabilities) == 0 {
		msg := pickText(isZH, "本次扫描未命中已知 CVE / OSV 漏洞记录，当前镜像可安心用于交付部署。", "No known CVE or OSV advisories matched the extracted packages.")
		if isZH {
			cur.drawTextZH(42, y-6, 10, 0.18, 0.36, 0.22, msg)
		} else {
			cur.drawTextASCII(42, y-6, 10, 0.18, 0.36, 0.22, msg)
		}
	} else {
		for idx, v := range summary.Vulnerabilities {
			if y < 86 {
				newPage()
				y = drawFindingsHeader(cur, 778)
			}
			if idx%2 == 1 {
				cur.drawRect(36, y-22, 523, 34, 0.98, 0.98, 1.0)
			}
			cur.drawStrokeRect(36, y-22, 523, 34, 0.90, 0.92, 0.96)
			sr, sg, sb := severityRGB(v.Severity)
			cur.drawTextASCIIBold(42, y-2, 9, 0.16, 0.24, 0.72, truncatePDFLine(v.CVEID, 20))
			if v.CVEURL != "" {
				cur.annots = append(cur.annots, pdfLinkAnnot{
					rect: [4]float64{40, y - 5, 152, y + 8},
					uri:  v.CVEURL,
				})
			}
			cur.drawTextASCIIBold(42, y-14, 8, sr, sg, sb, v.Severity)

			pkgLine := truncatePDFLine(fmt.Sprintf("%s (%s)", v.PackageName, v.Ecosystem), 24)
			verLine := truncatePDFLine(fmt.Sprintf("%s -> %s", v.InstalledVersion, firstNonEmpty(v.FixedVersion, "-")), 26)
			cur.drawTextASCIIBold(162, y-2, 8.6, 0.12, 0.14, 0.20, pkgLine)
			cur.drawTextASCII(162, y-14, 8.0, 0.38, 0.42, 0.50, verLine)

			if isZH {
				title := firstNonEmpty(v.TitleZH, v.TitleEN)
				rem := firstNonEmpty(v.RemediationZH, v.RemediationEN)
				cur.drawTextZH(316, y-2, 8.3, 0.12, 0.14, 0.20, truncateRunes(title, 34))
				cur.drawTextZH(316, y-14, 7.6, 0.36, 0.40, 0.48, truncateRunes(rem, 38))
			} else {
				title := firstNonEmpty(v.TitleEN, v.TitleZH)
				rem := firstNonEmpty(v.RemediationEN, v.RemediationZH)
				cur.drawTextASCII(316, y-2, 8.3, 0.12, 0.14, 0.20, truncatePDFLine(title, 44))
				cur.drawTextASCII(316, y-14, 7.6, 0.36, 0.40, 0.48, truncatePDFLine(rem, 48))
			}
			y -= 36
		}
	}

	// Footer on every page
	for i, p := range pages {
		footer := fmt.Sprintf("Saillet Registry Security Report  |  Page %d / %d  |  https://www.cve.org/", i+1, len(pages))
		p.drawTextASCII(36, 26, 8, 0.45, 0.48, 0.56, footer)
	}

	return serializePDFDocument(pages)
}

func severityRGB(sev string) (float64, float64, float64) {
	switch strings.ToUpper(sev) {
	case "CRITICAL":
		return 0.78, 0.12, 0.18
	case "HIGH":
		return 0.85, 0.40, 0.06
	case "MEDIUM":
		return 0.72, 0.52, 0.02
	default:
		return 0.20, 0.42, 0.72
	}
}

func pickText(zh bool, zhText, enText string) string {
	if zh {
		return zhText
	}
	return enText
}

func truncatePDFLine(s string, maxChars int) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " ")
	runes := []rune(s)
	if len(runes) <= maxChars {
		return s
	}
	return string(runes[:maxChars-1]) + "..."
}

func truncateRunes(s string, maxRunes int) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " ")
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes-1]) + "…"
}

func (p *pdfPage) drawRect(x, y, w, h, r, g, b float64) {
	fmt.Fprintf(&p.stream, "%.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f\n", r, g, b, x, y, w, h)
}

func (p *pdfPage) drawStrokeRect(x, y, w, h, r, g, b float64) {
	fmt.Fprintf(&p.stream, "0.6 w %.3f %.3f %.3f RG %.2f %.2f %.2f %.2f re S\n", r, g, b, x, y, w, h)
}

func (p *pdfPage) drawTextASCII(x, y, size, r, g, b float64, text string) {
	p.drawTextFont("F1", x, y, size, r, g, b, escapePDFWinAnsi(text))
}

func (p *pdfPage) drawTextASCIIBold(x, y, size, r, g, b float64, text string) {
	p.drawTextFont("F3", x, y, size, r, g, b, escapePDFWinAnsi(text))
}

func (p *pdfPage) drawTextZH(x, y, size, r, g, b float64, text string) {
	fmt.Fprintf(&p.stream, "BT /F2 %.2f Tf %.3f %.3f %.3f rg 1 0 0 1 %.2f %.2f Tm %s Tj ET\n",
		size, r, g, b, x, y, encodeUTF16BEHex(text))
}

func (p *pdfPage) drawTextFont(font string, x, y, size, r, g, b float64, escapedLiteral string) {
	fmt.Fprintf(&p.stream, "BT /%s %.2f Tf %.3f %.3f %.3f rg 1 0 0 1 %.2f %.2f Tm (%s) Tj ET\n",
		font, size, r, g, b, x, y, escapedLiteral)
}

func escapePDFWinAnsi(s string) string {
	var out strings.Builder
	for _, r := range s {
		switch {
		case r == '\\':
			out.WriteString(`\\`)
		case r == '(':
			out.WriteString(`\(`)
		case r == ')':
			out.WriteString(`\)`)
		case r >= 32 && r <= 126:
			out.WriteRune(r)
		default:
			out.WriteByte(' ')
		}
	}
	return out.String()
}

func encodeUTF16BEHex(s string) string {
	units := utf16.Encode([]rune(s))
	buf := make([]byte, len(units)*2)
	for i, u := range units {
		buf[i*2] = byte(u >> 8)
		buf[i*2+1] = byte(u)
	}
	return "<" + hex.EncodeToString(buf) + ">"
}

func serializePDFDocument(pages []*pdfPage) []byte {
	// Object table:
	// 1: Catalog
	// 2: Pages
	// 3: Font F1 (Helvetica)
	// 4: Font F2 (STSong-Light UniGB-UTF16-H CID Type0)
	// 5: Font F3 (Helvetica-Bold)
	// 6: CIDFont descendant for F2
	// Followed per page by Page obj, Content stream obj, and optional Link annot objs.
	objects := make([][]byte, 7)

	objects[3] = []byte("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	objects[5] = []byte("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
	objects[6] = []byte("<< /Type /Font /Subtype /CIDFontType0 /BaseFont /STSong-Light /CIDSystemInfo << /Registry (Adobe) /Ordering (GB1) /Supplement 4 >> /DW 1000 >>")
	objects[4] = []byte("<< /Type /Font /Subtype /Type0 /BaseFont /STSong-Light /Encoding /UniGB-UTF16-H /DescendantFonts [6 0 R] >>")

	pageRefs := make([]string, 0, len(pages))
	for _, p := range pages {
		pageObjID := len(objects)
		contentObjID := pageObjID + 1
		objects = append(objects, nil, nil)

		annotRefs := make([]string, 0, len(p.annots))
		for _, a := range p.annots {
			annotObjID := len(objects)
			annotBody := fmt.Sprintf("<< /Type /Annot /Subtype /Link /Rect [%.2f %.2f %.2f %.2f] /Border [0 0 0] /A << /S /URI /URI (%s) >> >>",
				a.rect[0], a.rect[1], a.rect[2], a.rect[3], escapePDFWinAnsi(a.uri))
			objects = append(objects, []byte(annotBody))
			annotRefs = append(annotRefs, fmt.Sprintf("%d 0 R", annotObjID))
		}

		annotsEntry := ""
		if len(annotRefs) > 0 {
			annotsEntry = " /Annots [" + strings.Join(annotRefs, " ") + "]"
		}
		pageDict := fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents %d 0 R%s >>",
			contentObjID, annotsEntry)
		objects[pageObjID] = []byte(pageDict)

		rawStream := p.stream.Bytes()
		contentObj := fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", len(rawStream), string(rawStream))
		objects[contentObjID] = []byte(contentObj)
		pageRefs = append(pageRefs, fmt.Sprintf("%d 0 R", pageObjID))
	}

	objects[1] = []byte("<< /Type /Catalog /Pages 2 0 R >>")
	objects[2] = []byte(fmt.Sprintf("<< /Type /Pages /Count %d /Kids [%s] >>", len(pageRefs), strings.Join(pageRefs, " ")))

	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	offsets := make([]int, len(objects))
	for id := 1; id < len(objects); id++ {
		offsets[id] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", id, string(objects[id]))
	}
	xrefOffset := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(objects))
	for id := 1; id < len(objects); id++ {
		fmt.Fprintf(&out, "%010d 00000 n \n", offsets[id])
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objects), xrefOffset)
	return out.Bytes()
}
