// SPDX-License-Identifier: MIT

package ui

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/lxn/walk"
	"golang.org/x/sys/windows"

	"github.com/amnezia-vpn/amneziawg-windows-client/pia"
	"github.com/amnezia-vpn/amneziawg-windows/v3/conf"
)

// The upstream serializer omits zero junk sizes; reintroduce these explicit
// values on export so PIA's full nine-value obfuscation profile survives.
func finderExportQuick(cfg *conf.Config) string {
	var explicit strings.Builder
	for _, f := range []struct {
		name string
		zero bool
	}{
		{"Jc", cfg.Interface.JunkPacketCount == 0},
		{"Jmin", cfg.Interface.JunkPacketMinSize == 0},
		{"Jmax", cfg.Interface.JunkPacketMaxSize == 0},
		{"S1", cfg.Interface.InitPacketJunkSize == 0},
		{"S2", cfg.Interface.ResponsePacketJunkSize == 0},
	} {
		if f.zero {
			explicit.WriteString(f.name + " = 0\n")
		}
	}
	return strings.Replace(cfg.ToWgQuick(), "[Interface]\n", "[Interface]\n"+explicit.String(), 1)
}

// Create new files only, with a protected DACL for this process user and
// LocalSystem. If a chosen volume doesn't support persistent ACLs, fail closed.
func finderWritePrivateConfig(path, data string) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	var volume [32768]uint16
	if err := windows.GetVolumePathName(name, &volume[0], uint32(len(volume))); err != nil {
		return err
	}
	if windows.GetDriveType(&volume[0]) == windows.DRIVE_REMOTE {
		return fmt.Errorf("select a private local folder")
	}
	var flags uint32
	if err := windows.GetVolumeInformation(&volume[0], nil, 0, nil, nil, &flags, nil, 0); err != nil {
		return err
	}
	if flags&0x00000008 == 0 { // FILE_PERSISTENT_ACLS
		return fmt.Errorf("select an ACL-capable local drive")
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	fh, err := windows.CreateFile(name, windows.GENERIC_WRITE, 0, &sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fh), path)
	_, writeErr := f.WriteString(data)
	closeErr := f.Close()
	if writeErr == nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		_ = os.Remove(path)
	}
	return writeErr
}

func (p *piaFinderPage) editSettings() {
	if p.busy {
		return
	}
	dlg, err := walk.NewDialog(p.owner)
	if err != nil {
		p.status.SetText("Could not open Finder settings.")
		return
	}
	defer dlg.Dispose()
	dlg.SetTitle("PIA Finder Settings")
	dlg.SetMinMaxSize(walk.Size{Width: 600, Height: 490}, walk.Size{})
	grid := walk.NewGridLayout()
	grid.SetMargins(walk.Margins{HNear: 12, VNear: 12, HFar: 12, VFar: 12})
	grid.SetSpacing(7)
	grid.SetColumnStretchFactor(1, 1)
	dlg.SetLayout(grid)
	b := &finderBuilder{}
	fields := []struct {
		name string
		val  string
		cue  string
	}{
		{"MTU", strconv.Itoa(p.cfg.MTU), "1280"},
		{"DNS (optional)", p.cfg.DNS, "Use addresses returned by PIA"},
		{"Reachability timeout, seconds", strconv.Itoa(int(p.test.ProbeTimeout / time.Second)), "3"},
		{"Handshake timeout, seconds", strconv.Itoa(int(p.test.HandshakeTimeout / time.Second)), "10"},
		{"HTTP check timeout, seconds", strconv.Itoa(int(p.test.HTTPTimeout / time.Second)), "10"},
		{"Speed timeout per direction, seconds", strconv.Itoa(int(p.test.SpeedTimeout / time.Second)), "30"},
		{"Connectivity check URL", p.test.CheckURL, "HTTPS URL"},
		{"Download URL", p.test.DownloadURL, "HTTPS URL; {bytes} expands to the configured size"},
		{"Upload URL", p.test.UploadURL, "HTTPS URL"},
		{"Download size, bytes", strconv.FormatInt(p.test.DownloadBytes, 10), "25000000"},
		{"Upload size, bytes", strconv.FormatInt(p.test.UploadBytes, 10), "5000000"},
	}
	edits := make([]*walk.LineEdit, len(fields))
	for i, field := range fields {
		label := b.label(dlg, field.name)
		edit := b.edit(dlg, field.cue, false)
		if b.err != nil {
			p.status.SetText("Could not create Finder settings controls.")
			return
		}
		edit.SetText(field.val)
		grid.SetRange(label, walk.Rectangle{X: 0, Y: i, Width: 1, Height: 1})
		grid.SetRange(edit, walk.Rectangle{X: 1, Y: i, Width: 1, Height: 1})
		edits[i] = edit
	}
	startRow := len(edits)
	modeLabel := b.label(dlg, "PIA protocol mode")
	mode := finderBuilt(b, func() (*walk.ComboBox, error) { return walk.NewComboBox(dlg) })
	allowPingFail := b.check(dlg, "Try the tunnel even when ICMP ping fails")
	foot := b.box(dlg, false)
	if b.err != nil {
		p.status.SetText("Could not create Finder settings controls.")
		return
	}
	grid.SetRange(modeLabel, walk.Rectangle{X: 0, Y: startRow, Width: 1, Height: 1})
	grid.SetRange(mode, walk.Rectangle{X: 1, Y: startRow, Width: 1, Height: 1})
	grid.SetRange(allowPingFail, walk.Rectangle{X: 0, Y: startRow + 1, Width: 2, Height: 1})
	grid.SetRange(foot, walk.Rectangle{X: 0, Y: startRow + 2, Width: 2, Height: 1})
	mode.SetModel([]string{"AmneziaWG only", "AmneziaWG, then WireGuard fallback", "WireGuard fallback only"})
	selected := 0
	if p.cfg.AllowFallback {
		selected = 1
	}
	if p.cfg.FallbackOnly {
		selected = 2
	}
	mode.SetCurrentIndex(selected)
	allowPingFail.SetChecked(p.test.TryAfterPingFailure)
	finderBuilt(b, func() (*walk.Spacer, error) { return walk.NewHSpacer(foot) })
	b.button(foot, "Restore defaults", func() {
		next := defaultFinderSettingsTexts()
		for i, s := range next {
			edits[i].SetText(s)
		}
		mode.SetCurrentIndex(0)
		allowPingFail.SetChecked(true)
	})
	ok := b.button(foot, "Save", func() {
		num := func(i int, min, max int64) (int64, error) {
			v, e := strconv.ParseInt(strings.TrimSpace(edits[i].Text()), 10, 64)
			if e != nil || v < min || v > max {
				return 0, fmt.Errorf("%s must be between %d and %d.", fields[i].name, min, max)
			}
			return v, nil
		}
		problem := func(e error) { walk.MsgBox(dlg, "Invalid Finder settings", e.Error(), walk.MsgBoxIconWarning) }
		mtu, e := num(0, 576, 65535)
		if e != nil {
			problem(e)
			return
		}
		probe, e := num(2, 1, 60)
		if e != nil {
			problem(e)
			return
		}
		hand, e := num(3, 1, 600)
		if e != nil {
			problem(e)
			return
		}
		http, e := num(4, 1, 600)
		if e != nil {
			problem(e)
			return
		}
		speed, e := num(5, 1, 600)
		if e != nil {
			problem(e)
			return
		}
		download, e := num(9, 1, 1000000000)
		if e != nil {
			problem(e)
			return
		}
		upload, e := num(10, 1, 1000000000)
		if e != nil {
			problem(e)
			return
		}
		opts := pia.Options{
			MTU: int(mtu), DNS: strings.TrimSpace(edits[1].Text()),
			AllowFallback: mode.CurrentIndex() == 1, FallbackOnly: mode.CurrentIndex() == 2,
		}
		if e := pia.ValidateOptions(opts); e != nil {
			problem(e)
			return
		}
		settings := p.test
		settings.ProbeTimeout = time.Duration(probe) * time.Second
		settings.HandshakeTimeout = time.Duration(hand) * time.Second
		settings.HTTPTimeout = time.Duration(http) * time.Second
		settings.SpeedTimeout = time.Duration(speed) * time.Second
		settings.CheckURL = strings.TrimSpace(edits[6].Text())
		settings.DownloadURL = strings.TrimSpace(edits[7].Text())
		settings.UploadURL = strings.TrimSpace(edits[8].Text())
		settings.DownloadBytes = download
		settings.UploadBytes = upload
		settings.TryAfterPingFailure = allowPingFail.Checked()
		if e := settings.Validate(); e != nil {
			problem(e)
			return
		}
		p.cfg, p.test = opts, settings
		dlg.Accept()
	})
	cancel := b.button(foot, "Cancel", dlg.Cancel)
	if b.err != nil {
		p.status.SetText("Could not create Finder settings controls.")
		return
	}
	dlg.SetDefaultButton(ok)
	dlg.SetCancelButton(cancel)
	if dlg.Run() == walk.DlgCmdOK {
		p.status.SetText("Finder settings saved for this session. Generation changes apply to new configs.")
	}
}

func defaultFinderSettingsTexts() []string {
	return []string{"1280", "", "3", "10", "10", "30",
		"https://www.gstatic.com/generate_204",
		"https://speed.cloudflare.com/__down?bytes={bytes}",
		"https://speed.cloudflare.com/__up",
		"25000000", "5000000"}
}
