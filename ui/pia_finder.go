// SPDX-License-Identifier: MIT

package ui

import (
	"context"
	"crypto/sha256"
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-windows-client/manager"
	"github.com/amnezia-vpn/amneziawg-windows-client/pia"
	"github.com/amnezia-vpn/amneziawg-windows-client/pia/credentials"
	"github.com/amnezia-vpn/amneziawg-windows-client/piatest"
	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
	"github.com/lxn/walk"
)

const finderTitle = "PIA AmneziaWG Finder"

// Finder operations are launched by this one UI thread, and all widget access
// including worker callbacks is marshalled back to it.
type piaFinderPage struct {
	*walk.TabPage
	owner *ManageTunnelsWindow

	loginForm, dashboard                                                                          *walk.Composite
	user, pass, proxy, filter                                                                     *walk.LineEdit
	remember                                                                                      *walk.CheckBox
	loginButton, forgetButton, logoutButton, settingsButton                                       *walk.PushButton
	generateButton, exportButton, testButton, csvButton, pruneButton, connectButton, cancelButton *walk.PushButton
	status, selectionCount                                                                        *walk.Label
	progress                                                                                      *walk.ProgressBar
	tabs                                                                                          *walk.TabWidget
	regionView, resultView                                                                        *walk.TableView
	regionModel                                                                                   *finderRegionModel
	resultModel                                                                                   *finderResultModel

	client      *pia.Client
	savedUser   string
	regions     []pia.Region
	owned       map[string]finderOwned
	cfg         pia.Options
	test        piatest.Settings
	cancel      context.CancelFunc
	busy        bool
	testRunning atomic.Bool
	disposed    atomic.Bool
}

type finderOwned struct {
	target piatest.Target
	digest [sha256.Size]byte
}

type finderRegionModel struct {
	walk.TableModelBase
	rows    []pia.Region
	chosen  map[string]bool
	detail  map[string]string
	onCheck func()
}

func (m *finderRegionModel) RowCount() int { return len(m.rows) }
func (m *finderRegionModel) Checked(i int) bool {
	return i >= 0 && i < len(m.rows) && m.chosen[m.rows[i].ID]
}
func (m *finderRegionModel) SetChecked(i int, checked bool) error {
	if i >= 0 && i < len(m.rows) {
		if checked {
			m.chosen[m.rows[i].ID] = true
		} else {
			delete(m.chosen, m.rows[i].ID)
		}
		m.onCheck()
	}
	return nil
}
func (m *finderRegionModel) Value(i, col int) any {
	r := m.rows[i]
	switch col {
	case 0:
		return r.Name
	case 1:
		return r.Country
	case 2:
		return r.ID
	case 3:
		if r.Offline {
			return "Yes"
		}
		return "No"
	default:
		return m.detail[r.ID]
	}
}

type finderResultModel struct {
	walk.TableModelBase
	walk.SorterBase
	rows []piatest.Result
}

var finderResultColumns = []struct {
	name  string
	width int
}{
	{"Region", 125}, {"Endpoint", 147}, {"Ping ms", 63}, {"Loss %", 62},
	{"UDP sent", 67}, {"Handshake", 76}, {"TTFB ms", 66},
	{"Down Mbps", 76}, {"Up Mbps", 73}, {"Status", 135},
}

func finderMetric(v float64, available bool) string {
	if !available {
		return ""
	}
	return strconv.FormatFloat(v, 'f', 2, 64)
}

func finderResultValue(r piatest.Result, col int) string {
	switch col {
	case 0:
		return r.Target.Region
	case 1:
		return r.Target.Endpoint
	case 2:
		return finderMetric(r.PingMS, r.PingMS >= 0)
	case 3:
		return finderMetric(r.LossPercent, r.LossPercent >= 0)
	case 4:
		return finderYesNo(r.UDPProbeSent)
	case 5:
		return finderYesNo(r.Handshake)
	case 6:
		return finderMetric(r.TTFBMS, r.TTFBMS >= 0)
	case 7:
		return finderMetric(r.DownloadMbps, r.DownloadMbps >= 0)
	case 8:
		return finderMetric(r.UploadMbps, r.UploadMbps >= 0)
	case 9:
		return r.Status
	default:
		return ""
	}
}
func finderYesNo(v bool) string {
	if v {
		return "Yes"
	}
	return "No"
}
func (m *finderResultModel) RowCount() int        { return len(m.rows) }
func (m *finderResultModel) Value(i, col int) any { return finderResultValue(m.rows[i], col) }
func (m *finderResultModel) sortRows(col int, order walk.SortOrder) {
	if col < 0 {
		return
	}
	sort.SliceStable(m.rows, func(i, j int) bool {
		a, b := finderResultValue(m.rows[i], col), finderResultValue(m.rows[j], col)
		if col == 2 || col == 3 || col == 6 || col == 7 || col == 8 {
			if a == "" || b == "" {
				return a != "" && b == ""
			}
			x, _ := strconv.ParseFloat(a, 64)
			y, _ := strconv.ParseFloat(b, 64)
			if order == walk.SortDescending {
				return x > y
			}
			return x < y
		}
		a, b = strings.ToLower(a), strings.ToLower(b)
		if order == walk.SortDescending {
			return a > b
		}
		return a < b
	})
}
func (m *finderResultModel) Sort(col int, order walk.SortOrder) error {
	m.sortRows(col, order)
	return m.SorterBase.Sort(col, order)
}

// Construction errors are captured once; no unusable Finder page is added to
// the manager if a Windows control could not be created.
type finderBuilder struct{ err error }

func finderBuilt[T any](b *finderBuilder, fn func() (T, error)) T {
	var zero T
	if b.err != nil {
		return zero
	}
	v, err := fn()
	if err != nil {
		b.err = err
	}
	return v
}
func (b *finderBuilder) box(parent walk.Container, vertical bool) *walk.Composite {
	w := finderBuilt(b, func() (*walk.Composite, error) { return walk.NewComposite(parent) })
	if w == nil {
		return nil
	}
	if vertical {
		w.SetLayout(walk.NewVBoxLayout())
	} else {
		w.SetLayout(walk.NewHBoxLayout())
	}
	w.Layout().SetMargins(walk.Margins{})
	w.Layout().SetSpacing(6)
	return w
}
func (b *finderBuilder) label(parent walk.Container, s string) *walk.Label {
	w := finderBuilt(b, func() (*walk.Label, error) { return walk.NewLabel(parent) })
	if w != nil {
		w.SetText(s)
	}
	return w
}
func (b *finderBuilder) edit(parent walk.Container, cue string, secret bool) *walk.LineEdit {
	w := finderBuilt(b, func() (*walk.LineEdit, error) { return walk.NewLineEdit(parent) })
	if w != nil {
		w.SetPasswordMode(secret)
		w.SetCueBanner(cue)
	}
	return w
}
func (b *finderBuilder) button(parent walk.Container, s string, fn func()) *walk.PushButton {
	w := finderBuilt(b, func() (*walk.PushButton, error) { return walk.NewPushButton(parent) })
	if w != nil {
		w.SetText(s)
		w.Clicked().Attach(fn)
	}
	return w
}
func (b *finderBuilder) check(parent walk.Container, s string) *walk.CheckBox {
	w := finderBuilt(b, func() (*walk.CheckBox, error) { return walk.NewCheckBox(parent) })
	if w != nil {
		w.SetText(s)
	}
	return w
}

func newPIAFinderPage(owner *ManageTunnelsWindow) (*piaFinderPage, error) {
	page, err := walk.NewTabPage()
	if err != nil {
		return nil, err
	}
	p := &piaFinderPage{TabPage: page, owner: owner, cfg: pia.Options{MTU: 1280},
		test: piatest.DefaultSettings(), owned: make(map[string]finderOwned)}
	p.SetTitle("PIA Finder")
	p.SetLayout(walk.NewVBoxLayout())
	p.regionModel = &finderRegionModel{chosen: make(map[string]bool), detail: make(map[string]string), onCheck: p.syncControls}
	p.resultModel = &finderResultModel{}
	_ = p.resultModel.Sort(-1, walk.SortAscending)
	b := &finderBuilder{}
	p.buildLogin(b)
	p.buildDashboard(b)
	p.status = b.label(p, "Sign in to load Private Internet Access locations.")
	progressBar := b.box(p, false)
	p.progress = finderBuilt(b, func() (*walk.ProgressBar, error) { return walk.NewProgressBar(progressBar) })
	p.cancelButton = b.button(progressBar, "Cancel", func() {
		if p.cancel != nil {
			p.cancel()
			p.status.SetText("Canceling… waiting for cleanup.")
			p.cancelButton.SetEnabled(false)
		}
	})
	if b.err != nil {
		page.Dispose()
		return nil, b.err
	}
	p.dashboard.SetVisible(false)
	p.progress.SetRange(0, 1)
	p.progress.SetVisible(false)
	p.Disposing().Attach(func() {
		p.disposed.Store(true)
		if p.cancel != nil {
			p.cancel()
		} else if p.client != nil {
			p.client.Close()
		}
	})
	p.loadRememberedUser()
	p.syncControls()
	return p, nil
}

func (p *piaFinderPage) buildLogin(b *finderBuilder) {
	p.loginForm = b.box(p, true)
	b.label(p.loginForm, "Sign in to Private Internet Access")
	form := b.box(p.loginForm, true)
	if form != nil {
		g := walk.NewGridLayout()
		g.SetMargins(walk.Margins{})
		g.SetSpacing(6)
		g.SetColumnStretchFactor(1, 1)
		form.SetLayout(g)
		for i, f := range []struct {
			label, cue string
			secret     bool
			out        **walk.LineEdit
		}{
			{"PIA username", "Account username", false, &p.user},
			{"Password", "Account password", true, &p.pass},
			{"API proxy (optional)", "http://host:port or socks5://host:port", true, &p.proxy},
		} {
			label := b.label(form, f.label)
			edit := b.edit(form, f.cue, f.secret)
			if b.err != nil {
				return
			}
			g.SetRange(label, walk.Rectangle{X: 0, Y: i, Width: 1, Height: 1})
			g.SetRange(edit, walk.Rectangle{X: 1, Y: i, Width: 1, Height: 1})
			*f.out = edit
		}
		p.pass.KeyDown().Attach(func(key walk.Key) {
			if key == walk.KeyReturn && !p.busy {
				p.login()
			}
		})
		p.proxy.KeyDown().Attach(func(key walk.Key) {
			if key == walk.KeyReturn && !p.busy {
				p.login()
			}
		})
	}
	p.remember = b.check(p.loginForm, "Remember in Windows Credential Manager")
	row := b.box(p.loginForm, false)
	p.loginButton = b.button(row, "Login", p.login)
	p.forgetButton = b.button(row, "Forget saved login", p.forget)
	finderBuilt(b, func() (*walk.Spacer, error) { return walk.NewHSpacer(row) })
	finderBuilt(b, func() (*walk.Spacer, error) { return walk.NewVSpacer(p.loginForm) })
}

func finderTableColumn(v *walk.TableView, title string, width int) {
	c := walk.NewTableViewColumn()
	c.SetName(title)
	c.SetTitle(title)
	c.SetWidth(width)
	v.Columns().Add(c)
}

func (p *piaFinderPage) buildDashboard(b *finderBuilder) {
	p.dashboard = b.box(p, true)
	bar := b.box(p.dashboard, false)
	b.label(bar, "Private Internet Access locations")
	finderBuilt(b, func() (*walk.Spacer, error) { return walk.NewHSpacer(bar) })
	p.settingsButton = b.button(bar, "Settings…", p.editSettings)
	p.logoutButton = b.button(bar, "Sign out", p.logout)
	p.tabs = finderBuilt(b, func() (*walk.TabWidget, error) { return walk.NewTabWidget(p.dashboard) })
	locations := finderBuilt(b, walk.NewTabPage)
	results := finderBuilt(b, walk.NewTabPage)
	if b.err != nil {
		return
	}
	locations.SetTitle("Locations")
	locations.SetLayout(walk.NewVBoxLayout())
	results.SetTitle("Results")
	results.SetLayout(walk.NewVBoxLayout())
	p.tabs.Pages().Add(locations)
	p.tabs.Pages().Add(results)
	search := b.box(locations, false)
	p.filter = b.edit(search, "Search name, country or ID", false)
	b.button(search, "Select all shown", func() {
		for _, r := range p.regionModel.rows {
			p.regionModel.chosen[r.ID] = true
		}
		p.regionModel.PublishRowsReset()
		p.syncControls()
	})
	b.button(search, "Clear", func() {
		clear(p.regionModel.chosen)
		p.regionModel.PublishRowsReset()
		p.syncControls()
	})
	p.regionView = finderBuilt(b, func() (*walk.TableView, error) { return walk.NewTableView(locations) })
	if b.err != nil {
		return
	}
	p.regionView.SetDoubleBuffering(true)
	p.regionView.SetCheckBoxes(true)
	p.regionView.SetAlternatingRowBG(true)
	p.regionView.SetGridlines(true)
	p.regionView.SetScrollbarOrientation(walk.Vertical | walk.Horizontal)
	for i, title := range []string{"Location", "Country", "Region ID", "Offline", "Generation"} {
		finderTableColumn(p.regionView, title, []int{170, 63, 145, 50, 180}[i])
	}
	p.regionView.SetModel(p.regionModel)
	p.filter.TextChanged().Attach(p.filterRegions)

	actions := b.box(locations, false)
	p.generateButton = b.button(actions, "Generate and import", p.generate)
	p.exportButton = b.button(actions, "Export .conf files…", p.exportConfigs)
	p.testButton = b.button(actions, "Test generated tunnels", p.runTests)
	p.selectionCount = b.label(actions, "0 selected")
	finderBuilt(b, func() (*walk.Spacer, error) { return walk.NewHSpacer(actions) })
	p.resultView = finderBuilt(b, func() (*walk.TableView, error) { return walk.NewTableView(results) })
	if b.err != nil {
		return
	}
	p.resultView.SetDoubleBuffering(true)
	p.resultView.SetAlternatingRowBG(true)
	p.resultView.SetGridlines(true)
	p.resultView.SetScrollbarOrientation(walk.Vertical | walk.Horizontal)
	for _, c := range finderResultColumns {
		finderTableColumn(p.resultView, c.name, c.width)
	}
	p.resultView.SetModel(p.resultModel)
	p.resultView.CurrentIndexChanged().Attach(p.syncControls)
	after := b.box(results, false)
	p.csvButton = b.button(after, "Export CSV…", p.exportCSV)
	p.pruneButton = b.button(after, "Keep only working tunnels…", p.prune)
	p.connectButton = b.button(after, "Connect selected", p.connect)
	finderBuilt(b, func() (*walk.Spacer, error) { return walk.NewHSpacer(after) })
}

func (p *piaFinderPage) syncControls() {
	// Selection notifications can arrive while native children are being built.
	if p.cancelButton == nil || p.connectButton == nil {
		return
	}
	free := !p.busy
	selected, visible := len(p.regionModel.chosen), 0
	for _, region := range p.regionModel.rows {
		if p.regionModel.chosen[region.ID] {
			visible++
		}
	}
	text := fmt.Sprintf("%d selected", selected)
	if visible < selected {
		text += fmt.Sprintf(" (%d hidden)", selected-visible)
	}
	p.selectionCount.SetText(text)
	p.loginButton.SetEnabled(free)
	p.user.SetEnabled(free)
	p.pass.SetEnabled(free)
	p.proxy.SetEnabled(free)
	p.remember.SetEnabled(free)
	p.forgetButton.SetEnabled(free && p.savedUser != "")
	p.logoutButton.SetEnabled(free)
	p.settingsButton.SetEnabled(free)
	p.regionView.SetEnabled(free)
	p.generateButton.SetEnabled(free && IsAdmin && len(p.regionModel.chosen) > 0)
	p.exportButton.SetEnabled(free && len(p.owned) > 0)
	p.testButton.SetEnabled(free && len(p.owned) > 0)
	p.csvButton.SetEnabled(free && len(p.resultModel.rows) > 0)
	n := p.resultView.CurrentIndex()
	canConnect := n >= 0 && n < len(p.resultModel.rows) && p.resultModel.rows[n].Working
	if canConnect {
		_, canConnect = p.owned[p.resultModel.rows[n].Target.Name]
	}
	p.connectButton.SetEnabled(free && canConnect)
	canPrune := false
	if free && IsAdmin {
		for _, result := range p.resultModel.rows {
			if finderPrunable(result) {
				if _, ok := p.owned[result.Target.Name]; ok {
					canPrune = true
					break
				}
			}
		}
	}
	p.pruneButton.SetEnabled(canPrune)
	p.cancelButton.SetEnabled(!free)
}

func (p *piaFinderPage) filterRegions() {
	query := strings.ToLower(strings.TrimSpace(p.filter.Text()))
	p.regionModel.rows = p.regionModel.rows[:0]
	for _, r := range p.regions {
		if query == "" || strings.Contains(strings.ToLower(r.Name), query) ||
			strings.Contains(strings.ToLower(r.Country), query) || strings.Contains(strings.ToLower(r.ID), query) {
			p.regionModel.rows = append(p.regionModel.rows, r)
		}
	}
	p.regionModel.PublishRowsReset()
	p.syncControls()
}

func (p *piaFinderPage) sync(fn func()) {
	if !p.disposed.Load() {
		p.owner.Synchronize(func() {
			if !p.disposed.Load() {
				fn()
			}
		})
	}
}

func (p *piaFinderPage) begin(label string, total int, cancelable bool) (context.Context, bool) {
	if p.busy {
		return nil, false
	}
	ctx, cancel := context.WithCancel(context.Background())
	p.busy = true
	p.cancel = cancel
	p.progress.SetRange(0, max(1, total))
	p.progress.SetValue(0)
	p.progress.SetVisible(true)
	p.status.SetText(label)
	p.syncControls()
	p.cancelButton.SetEnabled(cancelable)
	return ctx, true
}
func (p *piaFinderPage) finish(label string) {
	if p.cancel != nil {
		p.cancel()
	}
	p.cancel = nil
	p.busy = false
	if p.testRunning.Swap(false) {
		p.owner.tunnelsPage.SetEnabled(true)
	}
	p.progress.SetVisible(false)
	p.status.SetText(label)
	p.syncControls()
}

func (p *piaFinderPage) loadRememberedUser() {
	user, _, err := credentials.Load()
	if err != nil {
		p.status.SetText(err.Error())
		return
	}
	if user != "" {
		p.user.SetText(user)
		p.savedUser = user
		p.remember.SetChecked(true)
	}
}

func (p *piaFinderPage) forget() {
	if p.busy {
		return
	}
	if err := credentials.Delete(); err != nil {
		p.status.SetText(err.Error())
		return
	}
	p.savedUser = ""
	p.remember.SetChecked(false)
	p.pass.SetText("")
	p.status.SetText("Removed the saved login from Windows Credential Manager.")
	p.syncControls()
}

func (p *piaFinderPage) login() {
	if p.busy {
		return
	}
	user, password := strings.TrimSpace(p.user.Text()), p.pass.Text()
	if user == "" {
		p.status.SetText("Enter your PIA username.")
		return
	}
	remember := p.remember.Checked()
	if password == "" && remember && user == p.savedUser {
		saved, pwd, err := credentials.Load()
		if err != nil {
			p.status.SetText(err.Error())
			return
		}
		if saved == user {
			password = pwd
		}
	}
	if password == "" {
		p.status.SetText("Enter your PIA password.")
		return
	}
	client, err := pia.NewClient(strings.TrimSpace(p.proxy.Text()))
	if err != nil {
		p.status.SetText(err.Error())
		return
	}
	p.pass.SetText("")
	ctx, ok := p.begin("Signing in and loading PIA locations…", 1, true)
	if !ok {
		client.Close()
		return
	}
	go func() {
		err := client.Login(ctx, user, password)
		var regions []pia.Region
		if err == nil {
			regions, err = client.Regions(ctx)
		}
		if ctx.Err() != nil || p.disposed.Load() {
			password = ""
			client.Close()
			p.sync(func() { p.finish("Login canceled.") })
			return
		}
		if err != nil {
			password = ""
			client.Close()
			p.sync(func() { p.finish(err.Error()) })
			return
		}
		warning := ""
		if remember {
			if err := credentials.Save(user, password); err != nil {
				warning = err.Error()
			}
		} else if err := credentials.Delete(); err != nil {
			warning = err.Error()
		}
		password = ""
		sort.SliceStable(regions, func(i, j int) bool {
			a, b := strings.ToLower(regions[i].Name), strings.ToLower(regions[j].Name)
			if a == b {
				return regions[i].ID < regions[j].ID
			}
			return a < b
		})
		p.sync(func() {
			p.client = client
			p.regions = regions
			if warning == "" {
				p.savedUser = ""
				if remember {
					p.savedUser = user
				}
			}
			p.proxy.SetText("")
			p.filter.SetText("")
			p.filterRegions()
			p.loginForm.SetVisible(false)
			p.dashboard.SetVisible(true)
			p.tabs.SetCurrentIndex(0)
			report := fmt.Sprintf("%d locations loaded. Select regions to generate tunnels.", len(regions))
			if !IsAdmin {
				report = "Location list loaded. Windows administrator access is required to import or delete tunnels."
			}
			if warning != "" {
				report = warning + ". Signed in for this session."
			}
			p.finish(report)
		})
	}()
}

func (p *piaFinderPage) logout() {
	if p.busy || p.client == nil {
		return
	}
	p.client.Close()
	p.client = nil
	p.regions = nil
	clear(p.regionModel.chosen)
	p.filterRegions()
	p.dashboard.SetVisible(false)
	p.loginForm.SetVisible(true)
	p.remember.SetChecked(p.savedUser != "")
	p.pass.SetText("")
	p.status.SetText("Signed out. Generated tunnels remain in the Tunnels tab.")
	p.syncControls()
}

func finderFingerprint(cfg *conf.Config) [sha256.Size]byte {
	return sha256.Sum256([]byte(cfg.ToWgQuick()))
}

func finderStored(item finderOwned) (*conf.Config, bool) {
	tunnel := manager.Tunnel{Name: item.target.Name}
	cfg, err := tunnel.StoredConfig()
	return &cfg, err == nil && finderFingerprint(&cfg) == item.digest
}

func (p *piaFinderPage) generate() {
	if p.busy || p.client == nil || !IsAdmin {
		return
	}
	var chosen []pia.Region
	for _, r := range p.regions {
		if p.regionModel.chosen[r.ID] {
			chosen = append(chosen, r)
		}
	}
	if len(chosen) == 0 {
		return
	}
	client, opts := p.client, p.cfg
	ctx, ok := p.begin("Generating and importing tunnels…", len(chosen), true)
	if !ok {
		return
	}
	go func() {
		existing, err := manager.IPCClientTunnels()
		if err != nil {
			p.sync(func() { p.finish("Cannot read the existing tunnel list; no tunnels imported.") })
			return
		}
		names := make(map[string]bool, len(existing))
		for _, t := range existing {
			names[strings.ToLower(t.Name)] = true
		}
		imported, failed, skipped := 0, 0, 0
		for i, r := range chosen {
			if ctx.Err() != nil {
				break
			}
			state := ""
			name := "PIA-" + r.ID
			var item *finderOwned
			switch {
			case !conf.TunnelNameIsValid(name):
				state = "Invalid Windows tunnel name"
				failed++
			case names[strings.ToLower(name)]:
				state = "Name in use; unchanged"
				skipped++
			default:
				config, err := client.Generate(ctx, r, opts)
				if ctx.Err() != nil {
					break
				}
				if err != nil {
					state = err.Error()
					failed++
					break
				}
				if config.Name != name {
					state = "Unexpected generated name"
					failed++
					break
				}
				cfg, err := conf.FromWgQuick(config.Text, name)
				if err != nil {
					state = "AmneziaWG refused the generated configuration"
					failed++
					break
				}
				registration, err := manager.IPCClientNewFinderTunnel(cfg)
				if err != nil {
					state = "Tunnel import failed"
					failed++
					break
				}
				names[strings.ToLower(name)] = true
				t := piatest.Target{Name: registration.Name, Region: r.Name, Endpoint: config.Endpoint}
				if t.Region == "" {
					t.Region = r.ID
				}
				item = &finderOwned{target: t, digest: finderFingerprint(cfg)}
				imported++
				state = "Imported (AmneziaWG)"
				if config.Fallback {
					state = "Imported (fallback)"
				}
			}
			if state != "" {
				p.sync(func() {
					p.regionModel.detail[r.ID] = state
					if item != nil {
						p.owned[item.target.Name] = *item
					}
					p.regionModel.PublishRowsReset()
					p.progress.SetValue(i + 1)
					p.status.SetText(fmt.Sprintf("Generation %d / %d: %s", i+1, len(chosen), r.ID))
				})
			}
		}
		line := fmt.Sprintf("Imported %d; failed %d; skipped %d. See the Generation column.", imported, failed, skipped)
		if ctx.Err() != nil {
			line = "Canceled. " + line
		}
		if p.disposed.Load() {
			client.Close()
		}
		p.sync(func() { p.finish(line) })
	}()
}

func (p *piaFinderPage) ownedSorted() []finderOwned {
	items := make([]finderOwned, 0, len(p.owned))
	for _, v := range p.owned {
		items = append(items, v)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].target.Name < items[j].target.Name })
	return items
}

func (p *piaFinderPage) exportConfigs() {
	if p.busy || len(p.owned) == 0 {
		return
	}
	if walk.DlgCmdYes != walk.MsgBox(p.owner, "Export VPN configurations",
		"Exported .conf files contain private keys. Store them in a private local folder and do not share them.",
		walk.MsgBoxYesNo|walk.MsgBoxDefButton2|walk.MsgBoxIconWarning) {
		return
	}
	d := walk.FileDialog{Title: "Choose a private folder for .conf exports"}
	selected, err := d.ShowBrowseFolder(p.owner)
	if err != nil {
		p.status.SetText("Could not open the folder picker.")
		return
	}
	if !selected {
		return
	}
	items := p.ownedSorted()
	ctx, ok := p.begin("Exporting configurations…", len(items), true)
	if !ok {
		return
	}
	go func() {
		written, failed := 0, 0
		for i, item := range items {
			if ctx.Err() != nil {
				break
			}
			if cfg, ok := finderStored(item); ok {
				path := filepath.Join(d.FilePath, item.target.Name+".conf")
				if finderWritePrivateConfig(path, finderExportQuick(cfg)) == nil {
					written++
				} else {
					failed++
				}
			} else {
				failed++
			}
			p.sync(func() { p.progress.SetValue(i + 1) })
		}
		message := fmt.Sprintf("Exported %d .conf files; %d skipped or failed. Existing files were not overwritten.", written, failed)
		if ctx.Err() != nil {
			message = "Canceled. " + message
		}
		p.sync(func() { p.finish(message) })
	}()
}

func (p *piaFinderPage) runTests() {
	if p.busy || len(p.owned) == 0 {
		return
	}
	items := p.ownedSorted()
	s := p.test
	maxMB := float64(int64(len(items))*(s.DownloadBytes+s.UploadBytes)) / 1e6
	if maxMB > 300 && walk.DlgCmdYes != walk.MsgBox(p.owner, "Start Finder tests?",
		fmt.Sprintf("If all tunnels pass the connectivity check, the speed tests can transfer about %.0f MB, plus overhead. Continue?", maxMB),
		walk.MsgBoxYesNo|walk.MsgBoxDefButton2|walk.MsgBoxIconInformation) {
		return
	}
	ctx, ok := p.begin("Checking the stored configs before testing…", len(items), true)
	if !ok {
		return
	}
	p.testRunning.Store(true)
	p.owner.tunnelsPage.SetEnabled(false)
	p.resultModel.rows = nil
	p.resultModel.PublishRowsReset()
	p.tabs.SetCurrentIndex(1)
	go func() {
		var targets []piatest.Target
		skipped := 0
		for _, item := range items {
			if ctx.Err() != nil {
				break
			}
			if _, ok := finderStored(item); ok {
				targets = append(targets, item.target)
			} else {
				skipped++
			}
		}
		if len(targets) == 0 {
			p.sync(func() { p.finish("No unchanged generated tunnels available to test.") })
			return
		}
		p.sync(func() {
			p.progress.SetRange(0, len(targets))
			p.status.SetText(fmt.Sprintf("Testing 1 / %d: %s", len(targets), targets[0].Name))
		})
		runner := piatest.NewRunner(piatest.NewWindowsController(), piatest.NewWindowsProber())
		done := 0
		results, err := runner.Run(ctx, targets, s, func(result piatest.Result) {
			done++
			n := done
			p.sync(func() {
				p.resultModel.rows = append(p.resultModel.rows, result)
				p.resultModel.sortRows(p.resultModel.SortedColumn(), p.resultModel.SortOrder())
				p.resultModel.PublishRowsReset()
				p.progress.SetValue(n)
				if n < len(targets) {
					p.status.SetText(fmt.Sprintf("Testing %d / %d: %s", n+1, len(targets), targets[n].Name))
				}
			})
		})
		matches := 0
		for _, r := range results {
			if r.Working {
				matches++
			}
		}
		msg := fmt.Sprintf("%d working / %d tested", matches, len(results))
		if skipped > 0 {
			msg += fmt.Sprintf("; %d changed or missing configs skipped", skipped)
		}
		if err != nil {
			if ctx.Err() != nil && err == ctx.Err() {
				msg += ". Canceled."
			} else {
				msg += ". " + err.Error()
			}
		} else {
			msg += "."
		}
		p.sync(func() { p.finish(msg) })
	}()
}

func finderSafeCSV(value string) string {
	t := strings.TrimLeft(value, " \t\v\f\r\n\u00a0\ufeff")
	if strings.HasPrefix(value, "\t") || strings.HasPrefix(value, "\r") || strings.HasPrefix(value, "\n") ||
		(t != "" && strings.ContainsRune("=+-@", rune(t[0]))) {
		return "'" + value
	}
	return value
}

func (p *piaFinderPage) exportCSV() {
	if p.busy || len(p.resultModel.rows) == 0 {
		return
	}
	d := walk.FileDialog{Filter: "CSV files (*.csv)|*.csv", Title: "Export test results",
		FilePath: "pia-results-" + time.Now().Format("20060102-150405") + ".csv"}
	accepted, err := d.ShowSave(p.owner)
	if err != nil {
		p.status.SetText("Could not open the CSV export dialog.")
		return
	}
	if !accepted {
		return
	}
	if !strings.EqualFold(filepath.Ext(d.FilePath), ".csv") {
		d.FilePath += ".csv"
	}
	f, err := os.OpenFile(d.FilePath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		p.status.SetText("Could not create the CSV file. Choose a new filename.")
		return
	}
	// UTF-8 BOM is accepted by Excel and preserves Persian location names.
	_, err = f.WriteString("\ufeff")
	w := csv.NewWriter(f)
	w.UseCRLF = true
	header := make([]string, len(finderResultColumns)+1)
	for i, c := range finderResultColumns {
		header[i] = c.name
	}
	header[len(header)-1] = "Working"
	if err == nil {
		err = w.Write(header)
	}
	for _, r := range p.resultModel.rows {
		if err != nil {
			break
		}
		row := make([]string, len(header))
		for i := range finderResultColumns {
			row[i] = finderResultValue(r, i)
			if i == 0 || i == 1 || i == 9 {
				row[i] = finderSafeCSV(row[i])
			}
		}
		row[len(row)-1] = finderYesNo(r.Working)
		err = w.Write(row)
	}
	w.Flush()
	if err == nil {
		err = w.Error()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(d.FilePath)
		p.status.SetText("CSV export failed.")
		return
	}
	p.status.SetText(fmt.Sprintf("Exported %d result rows to CSV.", len(p.resultModel.rows)))
}

func finderPrunable(result piatest.Result) bool {
	if result.Working {
		return false
	}
	switch result.Status {
	case "Tunnel start failed", "No fresh handshake", "Through-tunnel HTTP check failed":
		return true
	}
	return false // Never delete untested/canceled configs or those affected by cleanup failure.
}

func (p *piaFinderPage) prune() {
	if !IsAdmin || p.busy {
		return
	}
	var removed []finderOwned
	for _, r := range p.resultModel.rows {
		if item, ok := p.owned[r.Target.Name]; ok && finderPrunable(r) {
			removed = append(removed, item)
		}
	}
	if len(removed) == 0 {
		return
	}
	if walk.DlgCmdYes != walk.MsgBox(p.owner, "Delete failed Finder tunnels?",
		fmt.Sprintf("Delete up to %d failed tunnels generated in this session? Working, changed, active and untested tunnels are kept.", len(removed)),
		walk.MsgBoxYesNo|walk.MsgBoxDefButton2|walk.MsgBoxIconWarning) {
		return
	}
	ctx, ok := p.begin("Removing failed Finder tunnels…", len(removed), true)
	if !ok {
		return
	}
	go func() {
		n := 0
		for i, item := range removed {
			if ctx.Err() != nil {
				break
			}
			t := manager.Tunnel{Name: item.target.Name}
			if _, matches := finderStored(item); matches {
				state, err := t.State()
				if err == nil && state == manager.TunnelStopped && t.Delete() == nil {
					p.sync(func() { delete(p.owned, item.target.Name) })
					n++
				}
			}
			p.sync(func() { p.progress.SetValue(i + 1) })
		}
		line := fmt.Sprintf("Deleted %d failed tunnels; %d kept or could not be removed.", n, len(removed)-n)
		if ctx.Err() != nil {
			line = "Canceled. " + line
		}
		p.sync(func() { p.finish(line) })
	}()
}

func (p *piaFinderPage) connect() {
	i := p.resultView.CurrentIndex()
	if p.busy || i < 0 || i >= len(p.resultModel.rows) || !p.resultModel.rows[i].Working {
		return
	}
	item, owned := p.owned[p.resultModel.rows[i].Target.Name]
	if !owned {
		return
	}
	timeout := p.test.HandshakeTimeout
	ctx, ok := p.begin("Connecting…", 1, false)
	if !ok {
		return
	}
	go func() {
		if _, matches := finderStored(item); !matches {
			p.sync(func() { p.finish("The stored config changed or was removed. Generate and test it again.") })
			return
		}
		controller := piatest.NewWindowsController()
		started := time.Now()
		err := controller.Connect(ctx, item.target.Name)
		if err != nil {
			p.sync(func() {
				p.finish("Could not start the selected tunnel. Disconnect any other tunnel and check the Tunnels tab.")
			})
			return
		}
		step, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		err = controller.AwaitHandshake(step, item.target, started)
		if err != nil {
			p.sync(func() { p.finish("Activation requested, but no fresh handshake was confirmed. Check the Tunnels tab.") })
			return
		}
		p.sync(func() { p.finish("Connected: " + item.target.Name + ". Use the Tunnels tab to disconnect.") })
	}()
}
