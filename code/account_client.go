package main

// Client side of "your data" (account.go): /me, /me export, /me delete and
// /admin restore FILE. Every step ends in a hub command or an HTTP request; the client
// adds only what it alone knows (how this device is connected) and the confirmations.

import (
	"archive/zip"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// meCmd is /me, /me export and /me delete.
func (c *client) meCmd(f []string) {
	sub := ""
	if len(f) > 0 {
		sub = strings.ToLower(f[0])
	}
	if sub != "" && sub != "export" && sub != "delete" {
		c.sys("usage: /me   |   /me export   |   /me delete")
		return
	}
	if !c.online.Load() {
		c.sys("offline")
		for _, l := range c.connLines() {
			c.addLine(c.active, "  "+l)
		}
		return
	}
	if c.legacy || !c.hubHas(capMe) {
		c.sys("this hub doesn't support /me (it is older than 2.1)")
		for _, l := range c.connLines() {
			c.addLine(c.active, "  "+l)
		}
		return
	}
	switch sub {
	case "":
		c.cmd("me", nil, func(m Msg) {
			c.printRes(m)
			if m.OK {
				for _, l := range c.connLines() {
					c.addLine(c.active, "  "+l)
				}
			}
		})
	case "export":
		c.exportAccount(nil)
	case "delete":
		c.deleteAccountFlow()
	}
}

// connLines describes how this device reaches the hub.
func (c *client) connLines() []string {
	cfg := c.snapshot()
	tls := "no (plain TCP)"
	if c.tlsCfg != nil {
		tls = "yes"
		if cfg.FP != "" {
			tls += " · pinned " + cfg.FP
		}
	}
	via := route{addr: c.tcpAddr}
	if r := c.route.Load(); r != nil {
		via = *r
	}
	label := c.pathName()
	if label == "" {
		label = pathLabel(via, nil)
	}
	out := []string{
		"device    " + cfg.Name,
		"hub       " + c.tcpAddr + " · TLS " + tls + " · path " + label,
	}
	if via.relay {
		out = append(out, "relay     "+via.addr)
	} else if via.addr != c.tcpAddr {
		out = append(out, "address   "+via.addr)
	}
	return out
}

// exportAccount asks the hub for an export and downloads it. then (optional) runs on
// the UI goroutine after the file is saved, and not at all if anything failed.
func (c *client) exportAccount(then func()) {
	c.sys("building your export on the hub…")
	user := c.me
	c.cmd("export", nil, func(m Msg) {
		if !m.OK {
			c.printRes(m)
			if then != nil {
				c.sys("account not deleted")
			}
			return
		}
		size, _ := strconv.ParseInt(m.Args["size"], 10, 64)
		c.afterExport = then
		go func() {
			p, err := c.downloadExport(m.Args["token"], user, size)
			c.status("")
			if err != nil {
				c.events <- Msg{T: "_exported", Text: err.Error()}
				return
			}
			c.events <- Msg{T: "_exported", OK: true, Text: p}
		}()
	})
}

// onExported handles the end of an export download (event goroutine).
func (c *client) onExported(m Msg) {
	then := c.afterExport
	c.afterExport = nil
	if !m.OK {
		c.sys("export failed: " + m.Text)
		if then != nil {
			c.sys("account not deleted")
		}
		return
	}
	c.sys("export saved to " + m.Text)
	if then != nil {
		then()
	}
}

// downloadExport fetches GET /export/TOKEN into <dir>/exports/<hub>-<user>-<yyyymmdd>.zip.
func (c *client) downloadExport(tok, user string, size int64) (string, error) {
	status, hdr, body, conn, err := httpDo(c.dial, c.httpAddr, "GET", "/export/"+escape(tok), c.authHeaders(), nil, 0)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if status != 200 {
		b, _ := io.ReadAll(body)
		return "", fmt.Errorf("hub: %d %s", status, strings.TrimSpace(string(b)))
	}
	// `cmd export` said how big the zip is; the reply has to be that long.
	if n, err := strconv.ParseInt(hdr["content-length"], 10, 64); err != nil || size <= 0 || n != size {
		return "", fmt.Errorf("the hub offered %s bytes for an export of %d", orDash(hdr["content-length"]), size)
	}
	dir := filepath.Join(c.dir, "exports")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	host, _, err := net.SplitHostPort(c.tcpAddr)
	if err != nil {
		host = c.tcpAddr
	}
	name := fmt.Sprintf("%s-%s-%s.zip", sanitizeName(host), sanitizeName(user), time.Now().Format("20060102"))
	dest := uniquePath(filepath.Join(dir, name))
	tmp := dest + ".part"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // holds the password hash
	if err != nil {
		return "", err
	}
	_, err = io.Copy(f, c.progress(body, size, "downloading your export"))
	if err == nil {
		err = f.Sync() // /me delete follows: the export has to be on disk
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = checkExportZip(tmp)
	}
	if err == nil {
		err = os.Rename(tmp, dest)
	}
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	return dest, nil
}

// checkExportZip reads every entry of a downloaded export, so a damaged one fails its
// CRC here and not on the day it is needed.
func checkExportZip(path string) error {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return fmt.Errorf("the download is not a valid zip: %w", err)
	}
	defer zr.Close()
	have := map[string]bool{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err == nil {
			_, err = io.Copy(io.Discard, rc)
			rc.Close()
		}
		if err != nil {
			return fmt.Errorf("the download is damaged (%s): %w", f.Name, err)
		}
		have[f.Name] = true
	}
	for _, n := range []string{"account.json", "messages.jsonl", "files.json", exportSigEntry} {
		if !have[n] {
			return fmt.Errorf("the download is not a whole export: %s is missing", n)
		}
	}
	return nil
}

// deleteAccountFlow is /me delete: type the account name, choose whether to export
// first, then `cmd deleteaccount`. Works in both TUIs through the input-line prompt.
func (c *client) deleteAccountFlow() {
	me := c.me
	if me == "" || c.role == "guest" {
		c.sys("guests have no account to delete")
		return
	}
	c.sys("deleting your account removes, on this hub: your sessions, device keys, memberships, invites, DMs, and your messages and files. Copies other people saved stay with them.")
	c.askPlain([]string{"type your account name (" + me + ") to delete it, anything else cancels:"}, func(a []string) {
		if !strings.EqualFold(strings.TrimSpace(a[0]), me) {
			c.sys("cancelled — account not deleted")
			return
		}
		send := func() {
			c.cmd("deleteaccount", map[string]string{"confirm": me}, c.onDeleted)
		}
		c.askPlain([]string{"export your data first? [Y/n]"}, func(b []string) {
			switch strings.ToLower(strings.TrimSpace(b[0])) {
			case "", "y", "yes":
				c.exportAccount(send)
			case "n", "no":
				send()
			default:
				c.sys("cancelled — account not deleted")
			}
		})
	})
}

func (c *client) onDeleted(m Msg) {
	c.printRes(m)
	if !m.OK {
		return
	}
	c.update(func(cf *Config) { cf.Session = "" })
	c.sys("this device is signed out — /quit, or /register CODE NAME to start again")
}

// restoreAccount is /admin restore FILE: POST the export zip to /restore. Runs on its
// own goroutine; results come back as events.
func (c *client) restoreAccount(p string) {
	say := func(s string) { c.events <- Msg{T: "_sys", Text: s} }
	f, err := os.Open(p)
	if err != nil {
		say("restore: " + err.Error())
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		say("restore: " + p + " is not a file")
		return
	}
	label := "uploading " + filepath.Base(p) + " to restore"
	status, _, body, conn, err := httpDo(c.dial, c.httpAddr, "POST", "/restore", c.authHeaders(), c.progress(f, st.Size(), label), st.Size())
	c.status("")
	if err != nil {
		say("restore failed: " + err.Error())
		return
	}
	defer conn.Close()
	b, err := io.ReadAll(body)
	if err != nil {
		say("restore: the hub's reply was cut off (" + err.Error() + "); check whether the account was restored")
		return
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if status != 200 {
		say(fmt.Sprintf("✗ restore refused (%d): %s", status, strings.Join(lines, " ")))
		return
	}
	for _, l := range lines {
		say(l)
	}
}
