package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestReferenceBots(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is needed for the reference bot smoke test")
	}
	examples, err := filepath.Abs("../examples/bots")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, dir, program, input, reply string
		args                             []string
	}{
		{"echo", filepath.Join(examples, "echo"), "go", "!ping", "pong", []string{"run", "."}},
		{"reminder", examples, python, "!remind 1s take a break", "take a break", []string{"reminder-bot.py"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			th := startHub(t)
			owner := th.dial(t)
			if m := owner.login("owner", th.pass); m.T != "ok" {
				t.Fatalf("owner login: %s", m.Code)
			}
			const pass = "conformance-pass-1"
			if m := owner.cmd("useradd", "", map[string]string{"name": tc.name, "pass": pass, "bot": "on"}); !m.OK {
				t.Fatalf("create bot: %s", m.Text)
			}
			owner.send(Msg{T: "sub", Ch: "general"})
			owner.recvT("synced")
			owner.recvT("join") // owner

			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, tc.program, tc.args...)
			cmd.Dir = tc.dir
			cmd.Env = append(os.Environ(),
				fmt.Sprintf("BCH_ADDR=127.0.0.1:%d", th.port), "BCH_CHANNEL=general",
				"BCH_USER="+tc.name, "BCH_PASSWORD="+pass, "BCH_SESSION=")
			cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				// Closing the bot session also stops the program started by go run.
				th.h.mu.Lock()
				for s := range th.h.sessions {
					if s.user.Name == tc.name {
						s.conn.Close()
					}
				}
				th.h.mu.Unlock()
				if err := cmd.Wait(); err != nil && !t.Failed() {
					t.Errorf("bot process: %v", err)
				}
			}()

			// A cold Go cache can take longer to start than the normal frame timeout.
			owner.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			if !owner.sc.Scan() {
				t.Fatalf("bot never subscribed: %v", owner.sc.Err())
			}
			owner.send(Msg{T: "msg", Ch: "general", Text: tc.input})
			owner.recvT("msg") // owner's command
			if m := owner.recvT("msg"); m.From != tc.name || m.Text != tc.reply || !m.Bot {
				t.Fatalf("bot reply: from=%q text=%q bot=%v", m.From, m.Text, m.Bot)
			}
		})
	}
}
