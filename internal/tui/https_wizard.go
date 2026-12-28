package tui

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/luckfu/gemini-hands/internal/config"
	"github.com/luckfu/gemini-hands/internal/httpsmode"
	"github.com/luckfu/gemini-hands/internal/i18n"
	"github.com/luckfu/gemini-hands/internal/setup"
)

func (m *Model) enterHTTPSWizard() {
	if _, err := config.ExpandWorkspace(m.inputs[1].Value()); err != nil {
		m.errText = err.Error()
		m.scrollManual = false
		return
	}
	m.errText = ""
	m.refreshHTTPSEnv()
	if strings.TrimSpace(m.inputs[3].Value()) == "" && m.httpsEnv.SuggestedIP != "" {
		m.inputs[3].SetValue(m.httpsEnv.SuggestedIP)
		m.inputs[3].CursorEnd()
	}
	m.focus = 0
	m.button = 0
	m.scrollTop = 0
	m.scrollManual = false
	m.screens = append(m.screens, scrHTTPSEnv)
	m.syncFocus()
}

func (m *Model) popWizardScreen(focusOnPrev, buttonOnPrev int) {
	if len(m.screens) > 1 {
		m.screens = m.screens[:len(m.screens)-1]
	}
	m.errText = ""
	m.focus = focusOnPrev
	m.button = buttonOnPrev
	m.scrollTop = 0
	m.scrollManual = false
	m.syncFocus()
}

func (m *Model) refreshHTTPSEnv() {
	fn := m.envProbe
	if fn == nil {
		fn = defaultEnvProbe
	}
	m.httpsEnv = fn(strings.TrimSpace(m.inputs[2].Value()), m.stagingIndex == 1, m.inputs[1].Value())
}

func (m *Model) refreshHTTPSDNS() {
	fn := m.dnsProbe
	if fn == nil {
		fn = defaultDNSProbe
	}
	m.httpsDNS = fn(strings.TrimSpace(m.inputs[2].Value()), strings.TrimSpace(m.inputs[3].Value()))
}

// --- Step 1/3: Environment Check ---

func (m *Model) keyHTTPSEnv(msg tea.KeyMsg) {
	switch msg.Type {
	case tea.KeyEsc:
		m.popWizardScreen(5, 0)
		return
	case tea.KeyPgUp:
		m.scrollPage(-5)
		return
	case tea.KeyPgDown:
		m.scrollPage(5)
		return
	case tea.KeyTab, tea.KeyDown:
		m.focus = (m.focus + 1) % 2
		m.scrollManual = false
		m.syncFocus()
		return
	case tea.KeyShiftTab, tea.KeyUp:
		m.focus = (m.focus + 1) % 2
		m.scrollManual = false
		m.syncFocus()
		return
	case tea.KeyLeft:
		if m.focus == 1 {
			m.button = (m.button + 2) % 3
			m.scrollManual = false
			return
		}
	case tea.KeyRight:
		if m.focus == 1 {
			m.button = (m.button + 1) % 3
			m.scrollManual = false
			return
		}
	case tea.KeySpace:
		if m.focus == 1 {
			m.activateHTTPSEnvButton()
			return
		}
		if len(msg.Runes) == 0 {
			msg = tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}}
		}
	case tea.KeyEnter:
		if m.focus == 1 {
			m.activateHTTPSEnvButton()
		} else {
			m.focus = 1
			m.button = 0
			m.syncFocus()
		}
		return
	}
	if m.focus == 0 {
		m.updateInputSlot(3, msg)
	}
}

func (m *Model) activateHTTPSEnvButton() {
	switch m.button {
	case 0:
		m.errText = ""
		m.focus = 0
		m.button = 0
		m.scrollTop = 0
		m.scrollManual = false
		m.screens = append(m.screens, scrHTTPSDomain)
		m.syncFocus()
	case 1:
		m.errText = ""
		m.refreshHTTPSEnv()
		if strings.TrimSpace(m.inputs[3].Value()) == "" && m.httpsEnv.SuggestedIP != "" {
			m.inputs[3].SetValue(m.httpsEnv.SuggestedIP)
			m.inputs[3].CursorEnd()
		}
	default:
		m.popWizardScreen(5, 0)
	}
}

func (m *Model) renderHTTPSEnv() (string, []hitBox) {
	lang := m.language
	r := ensureRenderer(m.renderer)
	_, contentWidth := layoutMetrics(m.width)
	header := m.headerLines(i18n.TLang(lang, "https.wiz1.title", nil), contentWidth)
	labelStyle := r.NewStyle().Bold(true)
	errStyle := r.NewStyle().Bold(true).Foreground(colorError)

	var body []string
	var bodyHits []bodyHit
	var secStart [2]int
	var secEnd [2]int

	cardText := formatHTTPSEnvReport(m.httpsEnv, lang)
	body = append(body, strings.Split(renderCard(r, cardText, contentWidth, colorAccent, false), "\n")...)
	body = append(body, "")

	secStart[0] = len(body)
	body = append(body, styleLines(wrapPlain(i18n.TLang(lang, "https.ip_label", nil), contentWidth), labelStyle)...)
	ipStart := len(body)
	body = append(body, strings.Split(renderInputBox(r, m.inputs[3], m.focus == 0, contentWidth), "\n")...)
	bodyHits = append(bodyHits, bodyHit{zone: zoneField, index: 3, y0: ipStart, y1: len(body)})
	secEnd[0] = len(body)

	if m.errText != "" {
		body = append(body, "")
		secStart[1] = len(body)
		body = append(body, styleLines(wrapPlain(m.errText, contentWidth), errStyle)...)
		secEnd[1] = len(body)
	} else {
		secStart[1] = 0
		secEnd[1] = len(body)
	}

	footer, footerHits := renderButtons(r, []buttonSpec{
		{label: i18n.TLang(lang, "https.btn_to_domain", nil), focused: m.focus == 1 && m.button == 0, primary: true},
		{label: i18n.TLang(lang, "https.btn_recheck", nil), focused: m.focus == 1 && m.button == 1, primary: false},
		{label: i18n.TLang(lang, "https.btn_back", nil), focused: m.focus == 1 && m.button == 2, primary: false},
	}, contentWidth)

	focusIdx := m.focus
	if focusIdx < 0 || focusIdx > 1 {
		focusIdx = 0
	}
	return composeScreenWithHits(r, m.width, m.height, header, body, footer, &m.scrollTop, secStart[focusIdx], secEnd[focusIdx], m.scrollManual, bodyHits, footerHits)
}

// --- Step 2/3: Domain & DNSPod Guide ---

func (m *Model) keyHTTPSDomain(msg tea.KeyMsg) {
	switch msg.Type {
	case tea.KeyEsc:
		m.popWizardScreen(1, 0)
		return
	case tea.KeyPgUp:
		m.scrollPage(-5)
		return
	case tea.KeyPgDown:
		m.scrollPage(5)
		return
	case tea.KeyTab:
		m.focus = (m.focus + 1) % 3
		m.scrollManual = false
		m.syncFocus()
		return
	case tea.KeyShiftTab:
		m.focus = (m.focus + 2) % 3
		m.scrollManual = false
		m.syncFocus()
		return
	case tea.KeyUp:
		if m.focus == 1 {
			m.setStagingIndex(m.stagingIndex - 1)
			return
		}
		m.focus = (m.focus + 2) % 3
		m.scrollManual = false
		m.syncFocus()
		return
	case tea.KeyDown:
		if m.focus == 1 {
			m.setStagingIndex(m.stagingIndex + 1)
			return
		}
		m.focus = (m.focus + 1) % 3
		m.scrollManual = false
		m.syncFocus()
		return
	case tea.KeyLeft:
		if m.focus == 1 {
			m.setStagingIndex(m.stagingIndex - 1)
			return
		}
		if m.focus == 2 {
			m.button = (m.button + 2) % 3
			m.scrollManual = false
			return
		}
	case tea.KeyRight:
		if m.focus == 1 {
			m.setStagingIndex(m.stagingIndex + 1)
			return
		}
		if m.focus == 2 {
			m.button = (m.button + 1) % 3
			m.scrollManual = false
			return
		}
	case tea.KeySpace:
		if m.focus == 1 {
			m.setStagingIndex(m.stagingIndex + 1)
			return
		}
		if m.focus == 2 {
			m.activateHTTPSDomainButton()
			return
		}
		if len(msg.Runes) == 0 {
			msg = tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}}
		}
	case tea.KeyEnter:
		if m.focus == 2 {
			m.activateHTTPSDomainButton()
		} else {
			m.focus = 2
			m.button = 0
			m.syncFocus()
		}
		return
	}
	if m.focus == 0 {
		m.updateInputSlot(2, msg)
	}
}

func (m *Model) activateHTTPSDomainButton() {
	switch m.button {
	case 0:
		domain, _, err := config.NormalizeHTTPSDomain(m.inputs[2].Value())
		if err != nil {
			m.errText = err.Error()
			m.scrollManual = false
			return
		}
		m.inputs[2].SetValue(domain)
		m.inputs[2].CursorEnd()
		m.errText = ""
		m.refreshHTTPSEnv()
		m.refreshHTTPSDNS()
		m.focus = 0
		m.button = 0
		m.scrollTop = 0
		m.scrollManual = false
		m.screens = append(m.screens, scrHTTPSDNS)
		m.syncFocus()
	case 1:
		// Save only without requesting any certificate.
		m.save(false)
	default:
		m.popWizardScreen(1, 0)
	}
}

func (m *Model) renderHTTPSDomain() (string, []hitBox) {
	lang := m.language
	r := ensureRenderer(m.renderer)
	_, contentWidth := layoutMetrics(m.width)
	header := m.headerLines(i18n.TLang(lang, "https.wiz2.title", nil), contentWidth)
	labelStyle := r.NewStyle().Bold(true)
	errStyle := r.NewStyle().Bold(true).Foreground(colorError)

	var body []string
	var bodyHits []bodyHit
	var secStart [3]int
	var secEnd [3]int

	secStart[0] = len(body)
	body = append(body, styleLines(wrapPlain(setup.URLLabel("https", lang), contentWidth), labelStyle)...)
	domStart := len(body)
	body = append(body, strings.Split(renderInputBox(r, m.inputs[2], m.focus == 0, contentWidth), "\n")...)
	bodyHits = append(bodyHits, bodyHit{zone: zoneField, index: 2, y0: domStart, y1: len(body)})
	secEnd[0] = len(body)
	body = append(body, "")

	secStart[1] = len(body)
	body = append(body, styleLines(wrapPlain(i18n.TLang(lang, "https.ca_label", nil), contentWidth), labelStyle)...)
	stgOffset := len(body)
	stgRows, stgHits := renderRadioGroup(r, []string{
		i18n.TLang(lang, "https.ca_prod", nil),
		i18n.TLang(lang, "https.ca_staging", nil),
	}, m.stagingIndex, m.focus == 1, contentWidth, zoneStaging)
	body = append(body, stgRows...)
	for _, h := range stgHits {
		h.y0 += stgOffset
		h.y1 += stgOffset
		bodyHits = append(bodyHits, h)
	}
	secEnd[1] = len(body)
	body = append(body, "")

	guideStart := len(body)
	guideText := formatDNSGuideCard(m.inputs[2].Value(), m.inputs[3].Value(), lang)
	body = append(body, strings.Split(renderCard(r, guideText, contentWidth, colorAccent, false), "\n")...)
	if m.errText != "" {
		errStart := len(body)
		body = append(body, styleLines(wrapPlain(m.errText, contentWidth), errStyle)...)
		secStart[2] = errStart
		secEnd[2] = len(body)
	} else {
		secStart[2] = guideStart
		secEnd[2] = len(body)
	}

	footer, footerHits := renderButtons(r, []buttonSpec{
		{label: i18n.TLang(lang, "https.btn_to_dns", nil), focused: m.focus == 2 && m.button == 0, primary: true},
		{label: i18n.TLang(lang, "https.btn_save_later", nil), focused: m.focus == 2 && m.button == 1, primary: false},
		{label: i18n.TLang(lang, "https.btn_back", nil), focused: m.focus == 2 && m.button == 2, primary: false},
	}, contentWidth)

	focusIdx := m.focus
	if focusIdx < 0 || focusIdx > 2 {
		focusIdx = 0
	}
	return composeScreenWithHits(r, m.width, m.height, header, body, footer, &m.scrollTop, secStart[focusIdx], secEnd[focusIdx], m.scrollManual, bodyHits, footerHits)
}

// --- Step 3/3: DNS Check & Issue Confirmation ---

func (m *Model) keyHTTPSDNS(msg tea.KeyMsg) {
	switch msg.Type {
	case tea.KeyEsc:
		m.popWizardScreen(2, 0)
	case tea.KeyPgUp:
		m.scrollPage(-5)
	case tea.KeyPgDown:
		m.scrollPage(5)
	case tea.KeyTab, tea.KeyRight, tea.KeyDown:
		m.button = (m.button + 1) % 4
		m.scrollManual = false
	case tea.KeyShiftTab, tea.KeyLeft, tea.KeyUp:
		m.button = (m.button + 3) % 4
		m.scrollManual = false
	case tea.KeyEnter, tea.KeySpace:
		m.activateHTTPSDNSButton()
	}
}

func (m *Model) activateHTTPSDNSButton() {
	switch m.button {
	case 0:
		// Block premature Let's Encrypt certificate requests when mandatory local ports/storage or DNS are unready.
		if reason := m.preflightBlockReason(); reason != "" {
			m.errText = reason
			m.scrollManual = false
			return
		}
		m.save(true)
	case 1:
		m.errText = ""
		m.refreshHTTPSEnv()
		m.refreshHTTPSDNS()
	case 2:
		m.save(false)
	default:
		m.popWizardScreen(2, 0)
	}
}

func (m *Model) preflightBlockReason() string {
	if !m.httpsEnv.Port443.OK() {
		if m.language == "zh" {
			return fmt.Sprintf("443 端口当前不可监听 (%s: %s)。请先解决端口占用或使用 setcap 赋权后点击「重新检测」，或先点击「只保存（稍后启动）」。", m.httpsEnv.Port443.State, m.httpsEnv.Port443.Detail)
		}
		return fmt.Sprintf("Port 443 is not ready (%s: %s). Fix port permissions/conflicts and press Re-check, or choose Save only.", m.httpsEnv.Port443.State, m.httpsEnv.Port443.Detail)
	}
	if !m.httpsEnv.StorageOK {
		if m.language == "zh" {
			return fmt.Sprintf("证书目录不可写 (%s)。请修复目录权限后重试。", m.httpsEnv.StorageErr)
		}
		return fmt.Sprintf("Certificate directory is not writable (%s).", m.httpsEnv.StorageErr)
	}
	switch m.httpsDNS.Status {
	case httpsmode.DNSStatusNotFound:
		if m.language == "zh" {
			return "尚未检测到该域名的 A / AAAA 解析记录。为避免触发 Let's Encrypt 速率限制，请等 DNS 生效后点「重新检测」，或先点「只保存（稍后启动）」。"
		}
		return "No A/AAAA DNS records detected yet. Wait for DNS propagation and press Re-check, or choose Save only to avoid Let's Encrypt rate limits."
	case httpsmode.DNSStatusPrivateOrFakeIP:
		if m.language == "zh" {
			return fmt.Sprintf("DNS 解析到了内网或代理 Fake-IP (%s)，公网 CA 无法连接验证。请检查本机代理或 DNS 记录后「重新检测」，或先「只保存」。", strings.Join(m.httpsDNS.AllIPs(), ", "))
		}
		return fmt.Sprintf("DNS resolved to a private/Fake-IP (%s) unreachable by Let's Encrypt. Fix DNS/proxy and Re-check, or choose Save only.", strings.Join(m.httpsDNS.AllIPs(), ", "))
	case httpsmode.DNSStatusNetworkError:
		if m.language == "zh" {
			return fmt.Sprintf("DNS 查询遇到网络异常 (%s)。请检查网络后「重新检测」，或先「只保存（稍后启动）」。", m.httpsDNS.Detail)
		}
		return fmt.Sprintf("DNS query failed due to network error (%s). Check connectivity and Re-check, or choose Save only.", m.httpsDNS.Detail)
	}
	return ""
}

func (m *Model) renderHTTPSDNS() (string, []hitBox) {
	lang := m.language
	r := ensureRenderer(m.renderer)
	_, contentWidth := layoutMetrics(m.width)
	header := m.headerLines(i18n.TLang(lang, "https.wiz3.title", nil), contentWidth)
	errStyle := r.NewStyle().Bold(true).Foreground(colorError)

	cardText := formatDNSCheckCard(m.httpsDNS, m.httpsEnv, m.stagingIndex == 1, lang)
	body := strings.Split(renderCard(r, cardText, contentWidth, colorAccent, false), "\n")
	focusStart := 0
	if m.errText != "" {
		body = append(body, "")
		focusStart = len(body)
		body = append(body, styleLines(wrapPlain(m.errText, contentWidth), errStyle)...)
	}

	footer, footerHits := renderButtons(r, []buttonSpec{
		{label: i18n.TLang(lang, "https.btn_save_issue", nil), focused: m.button == 0, primary: true},
		{label: i18n.TLang(lang, "https.btn_recheck", nil), focused: m.button == 1, primary: false},
		{label: i18n.TLang(lang, "https.btn_save_later", nil), focused: m.button == 2, primary: false},
		{label: i18n.TLang(lang, "https.btn_back", nil), focused: m.button == 3, primary: false},
	}, contentWidth)

	return composeScreenWithHits(r, m.width, m.height, header, body, footer, &m.scrollTop, focusStart, len(body), m.scrollManual, nil, footerHits)
}

func formatHTTPSEnvReport(rep httpsmode.EnvReport, lang string) string {
	var lines []string
	if lang == "zh" {
		if len(rep.PublicIPv4) > 0 || len(rep.PublicIPv6) > 0 {
			all := append(append([]string(nil), rep.PublicIPv4...), rep.PublicIPv6...)
			lines = append(lines, "[OK] 检测到网卡公网 IP: "+strings.Join(all, ", "))
		} else if rep.BehindNAT {
			lines = append(lines, "[提示] 本机网卡为内网/NAT 地址 ("+strings.Join(rep.PrivateIPv4, ", ")+")，请在下方填入云服务器弹性公网 IP")
		} else {
			lines = append(lines, "[提示] 未直接从网卡识别到公网 IP，可在下方手动填写目标公网 IP")
		}

		switch rep.Port443.State {
		case httpsmode.PortAvailable:
			lines = append(lines, "[OK] 443 端口 (HTTPS / TLS-ALPN-01): 可监听")
		case httpsmode.PortActiveBySelf:
			lines = append(lines, fmt.Sprintf("[OK] 443 端口: 当前已由本服务监听 (pid %d)", rep.Port443.PID))
		case httpsmode.PortPermissionDenied:
			lines = append(lines, "[未就绪] 443 端口: 监听权限不足（Linux 普通用户请执行 sudo setcap 'cap_net_bind_service=+ep' ./gemini-hands）")
		default:
			lines = append(lines, fmt.Sprintf("[未就绪] 443 端口: 已被占用或不可用 (%s)", rep.Port443.Detail))
		}

		if rep.Port80.OK() {
			lines = append(lines, "[OK] 80 端口 (可选 ACME HTTP-01): 可监听")
		} else {
			lines = append(lines, fmt.Sprintf("[可选] 80 端口不可用 (%s)，启动时将自动仅通过 443 端口 TLS-ALPN-01 申请证书", rep.Port80.State))
		}

		if rep.StorageOK {
			lines = append(lines, "[OK] 证书存储目录可写: "+rep.StorageDir)
		} else {
			lines = append(lines, "[未就绪] 证书存储目录异常: "+rep.StorageErr)
		}

		if rep.WorkspaceOK {
			lines = append(lines, "[OK] 工作目录有效: "+rep.Workspace)
		} else {
			lines = append(lines, "[未就绪] 工作目录异常: "+rep.WorkspaceErr)
		}

		if rep.ExistingCert.Exists && !rep.ExistingCert.Expired {
			lines = append(lines, fmt.Sprintf("[OK] 检测到已有有效证书: 剩余 %.1f 天（签发者: %s）", rep.ExistingCert.RemainingDays, rep.ExistingCert.Issuer))
		} else if rep.ExistingCert.Exists && rep.ExistingCert.Expired {
			lines = append(lines, "[提示] 本地已有证书已过期，启动服务时将自动重新签发")
		}

		if rep.ClockOK {
			lines = append(lines, "[OK] 系统时间正常: "+rep.SystemTime.Format("2006-01-02 15:04:05 MST"))
		} else {
			lines = append(lines, "[警告] 系统时间异常: "+rep.ClockWarning)
		}

		lines = append(lines, "")
		lines = append(lines, "重要提示: 本机端口可监听不代表公网可达。请确认云服务器安全组（入站规则）与系统防火墙 (ufw/firewalld) 已放行 TCP 443 端口（可选放行 TCP 80）。")
		return strings.Join(lines, "\n")
	}

	if len(rep.PublicIPv4) > 0 || len(rep.PublicIPv6) > 0 {
		all := append(append([]string(nil), rep.PublicIPv4...), rep.PublicIPv6...)
		lines = append(lines, "[OK] Public interface IP: "+strings.Join(all, ", "))
	} else if rep.BehindNAT {
		lines = append(lines, "[Note] Host NIC is behind NAT ("+strings.Join(rep.PrivateIPv4, ", ")+"); confirm your server's public IP below")
	} else {
		lines = append(lines, "[Note] Could not auto-detect public IP from NICs; enter your server's public IP below")
	}

	switch rep.Port443.State {
	case httpsmode.PortAvailable:
		lines = append(lines, "[OK] Port 443 (HTTPS / TLS-ALPN-01): available to bind")
	case httpsmode.PortActiveBySelf:
		lines = append(lines, fmt.Sprintf("[OK] Port 443: active by gemini-hands (pid %d)", rep.Port443.PID))
	case httpsmode.PortPermissionDenied:
		lines = append(lines, "[Blocked] Port 443: permission denied (on Linux run: sudo setcap 'cap_net_bind_service=+ep' ./gemini-hands)")
	default:
		lines = append(lines, fmt.Sprintf("[Blocked] Port 443: occupied or unavailable (%s)", rep.Port443.Detail))
	}

	if rep.Port80.OK() {
		lines = append(lines, "[OK] Port 80 (optional ACME HTTP-01): available")
	} else {
		lines = append(lines, fmt.Sprintf("[Optional] Port 80 unavailable (%s); port 443 TLS-ALPN-01 will be used", rep.Port80.State))
	}

	if rep.StorageOK {
		lines = append(lines, "[OK] Certificate directory writable: "+rep.StorageDir)
	} else {
		lines = append(lines, "[Blocked] Certificate directory error: "+rep.StorageErr)
	}

	if rep.WorkspaceOK {
		lines = append(lines, "[OK] Workspace valid: "+rep.Workspace)
	} else {
		lines = append(lines, "[Blocked] Workspace error: "+rep.WorkspaceErr)
	}

	if rep.ExistingCert.Exists && !rep.ExistingCert.Expired {
		lines = append(lines, fmt.Sprintf("[OK] Existing valid certificate found: %.1f days left (%s)", rep.ExistingCert.RemainingDays, rep.ExistingCert.Issuer))
	} else if rep.ExistingCert.Exists && rep.ExistingCert.Expired {
		lines = append(lines, "[Note] Existing certificate is expired; serve will renew automatically")
	}

	if rep.ClockOK {
		lines = append(lines, "[OK] System clock: "+rep.SystemTime.Format("2006-01-02 15:04:05 MST"))
	} else {
		lines = append(lines, "[Warning] System clock skew: "+rep.ClockWarning)
	}

	lines = append(lines, "")
	lines = append(lines, "Important: Local port bindability does not guarantee public reachability. Ensure your cloud security group and host firewall allow inbound TCP 443 (and optional TCP 80).")
	return strings.Join(lines, "\n")
}

func formatDNSGuideCard(rawDomain, rawIP, lang string) string {
	sampleDomain := strings.TrimSpace(rawDomain)
	if sampleDomain == "" {
		sampleDomain = "mcp.example.com"
	}
	guide := httpsmode.BuildDNSGuide(sampleDomain, rawIP)
	targetIP := guide.TargetIP
	if targetIP == "" {
		if lang == "zh" {
			targetIP = "<你的服务器公网 IP>"
		} else {
			targetIP = "<your-server-public-ip>"
		}
	}
	if lang == "zh" {
		return strings.Join([]string{
			fmt.Sprintf("待配置域名: %s（主域名: %s）", guide.Domain, guide.Zone),
			fmt.Sprintf("  主机记录: %s", guide.HostRecord),
			fmt.Sprintf("  记录类型: %s", guide.RecordType),
			fmt.Sprintf("  记录值:   %s", targetIP),
			"  建议 TTL: 600 秒",
			"",
			"腾讯云 DNSPod 配置指引（其他 DNS 服务商同理）:",
			fmt.Sprintf("1. 打开腾讯云 DNSPod「DNS 解析」控制台，点进域名 %s。", guide.Zone),
			fmt.Sprintf("2. 点击「添加记录」：主机记录填 %s，记录类型选 %s，线路类型保持「默认」，记录值填 %s，点击保存。", guide.HostRecord, guide.RecordType, targetIP),
			"3. 请勿开启 CDN 或代理转发（必须让公网 TCP 443 直达本服务器以完成 TLS-ALPN-01 验证）。",
		}, "\n")
	}
	return strings.Join([]string{
		fmt.Sprintf("Domain to configure: %s (Zone: %s)", guide.Domain, guide.Zone),
		fmt.Sprintf("  Host Record: %s", guide.HostRecord),
		fmt.Sprintf("  Record Type: %s", guide.RecordType),
		fmt.Sprintf("  Target IP:   %s", targetIP),
		"  TTL:         600s",
		"",
		"DNS Setup Guide (Tencent Cloud DNSPod example; works with any DNS provider):",
		fmt.Sprintf("1. Open Tencent Cloud DNSPod console and select domain %s.", guide.Zone),
		fmt.Sprintf("2. Click Add Record: Host=%s, Type=%s, Line=Default, Value=%s, then Save.", guide.HostRecord, guide.RecordType, targetIP),
		"3. Keep DNS-only mode (do not enable CDN/TLS proxy interception so TCP 443 reaches this host directly).",
	}, "\n")
}

func formatDNSCheckCard(dns httpsmode.DNSCheck, env httpsmode.EnvReport, staging bool, lang string) string {
	v4 := "(none)"
	if len(dns.IPv4) > 0 {
		v4 = strings.Join(dns.IPv4, ", ")
	}
	v6 := "(none)"
	if len(dns.IPv6) > 0 {
		v6 = strings.Join(dns.IPv6, ", ")
	}
	expected := dns.ExpectedIP
	if expected == "" {
		if lang == "zh" {
			expected = "（未指定，按实际公网解析核对）"
		} else {
			expected = "(not specified — verify resolved IP matches your server)"
		}
	}

	if lang == "zh" {
		caText := "Let's Encrypt 正式环境 (Production)"
		if staging {
			caText = "Let's Encrypt 测试环境 (Staging)"
		}
		var statusLine string
		switch dns.Status {
		case httpsmode.DNSStatusOK:
			statusLine = "[OK] DNS 解析已生效，记录指向公网地址。"
		case httpsmode.DNSStatusMismatch:
			statusLine = "[提示] DNS 解析结果与填写的目标 IP 不一致。若服务器处于 NAT、多网卡或出入口 IP 不同，且解析结果确实是你的公网入口 IP，可直接继续；否则请返回修改。"
		case httpsmode.DNSStatusPrivateOrFakeIP:
			statusLine = "[未就绪] 域名解析到了内网或本地代理 Fake-IP 地址，Let's Encrypt 无法从公网验证。"
		case httpsmode.DNSStatusNotFound:
			statusLine = "[未就绪] 暂未查到 A 或 AAAA 记录（DNS 可能尚未配置或仍在传播中）。"
		default:
			statusLine = "[未就绪] DNS 查询出现网络错误: " + dns.Detail
		}
		return strings.Join([]string{
			fmt.Sprintf("检测域名:   %s", dns.Domain),
			fmt.Sprintf("预期公网IP: %s", expected),
			fmt.Sprintf("A 记录:     %s", v4),
			fmt.Sprintf("AAAA 记录:  %s", v6),
			fmt.Sprintf("签发环境:   %s", caText),
			fmt.Sprintf("最终地址:   https://%s/mcp", dns.Domain),
			"",
			statusLine,
			"说明: 本机端口可监听不代表公网 443 入站一定可达。选择「只保存」不会发起证书申请；确认无误后选择「保存并启动」开始签发证书。",
		}, "\n")
	}

	caText := "Let's Encrypt Production"
	if staging {
		caText = "Let's Encrypt Staging"
	}
	var statusLine string
	switch dns.Status {
	case httpsmode.DNSStatusOK:
		statusLine = "[OK] DNS resolution succeeded and points to a public IP."
	case httpsmode.DNSStatusMismatch:
		statusLine = "[Warning] Resolved IP differs from target IP. If this host uses NAT / dual-NIC with separate ingress IP and the resolved IP is your true public ingress, you may proceed; otherwise go back and update DNS."
	case httpsmode.DNSStatusPrivateOrFakeIP:
		statusLine = "[Blocked] Domain resolves to a private/loopback/Fake-IP address unreachable from Let's Encrypt."
	case httpsmode.DNSStatusNotFound:
		statusLine = "[Blocked] No A or AAAA records found yet (DNS not configured or still propagating)."
	default:
		statusLine = "[Blocked] DNS lookup network error: " + dns.Detail
	}
	return strings.Join([]string{
		fmt.Sprintf("Domain:      %s", dns.Domain),
		fmt.Sprintf("Expected IP: %s", expected),
		fmt.Sprintf("A Records:   %s", v4),
		fmt.Sprintf("AAAA:        %s", v6),
		fmt.Sprintf("CA Mode:     %s", caText),
		fmt.Sprintf("MCP URL:     https://%s/mcp", dns.Domain),
		"",
		statusLine,
		"Note: Local port bindability does not prove public TCP 443 reachability. 'Save only' writes config without contacting Let's Encrypt; 'Save & start' launches the server and obtains the certificate.",
	}, "\n")
}
