package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"time"
)

func main() {
	address, channel := os.Getenv("BCH_ADDR"), os.Getenv("BCH_CHANNEL")
	auth := map[string]string{"session": os.Getenv("BCH_SESSION")}
	if auth["session"] == "" {
		auth = map[string]string{"user": os.Getenv("BCH_USER"), "pass": os.Getenv("BCH_PASSWORD")}
	}
	if address == "" || channel == "" || (auth["session"] == "" && (auth["user"] == "" || auth["pass"] == "")) {
		log.Fatal("set BCH_ADDR, BCH_CHANNEL, and either BCH_SESSION or BCH_USER and BCH_PASSWORD")
	}
	conn, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	if err := run(conn, channel, auth); err != nil {
		log.Fatal(err)
	}
}

func run(conn io.ReadWriter, channel string, auth map[string]string) error {
	send := json.NewEncoder(conn).Encode
	if err := send(map[string]any{"t": "hello", "v": 3, "device": "echo-bot", "auth": auth}); err != nil {
		return err
	}
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 4096), 8<<20)
	var me string
	ready := false
	for scanner.Scan() {
		var m struct {
			T, Ch, User, From, Text, Code string
			Hist                          bool
		}
		if err := json.Unmarshal(scanner.Bytes(), &m); err != nil {
			return err
		}
		switch m.T {
		case "err":
			return fmt.Errorf("hub refused request (%s)", m.Code)
		case "ok":
			me = m.User
			if err := send(map[string]string{"t": "sub", "ch": channel}); err != nil {
				return err
			}
		case "synced":
			ready = m.Ch == channel
		case "msg":
			if ready && m.Ch == channel && !m.Hist && m.From != me && m.Text == "!ping" {
				if err := send(map[string]string{"t": "msg", "ch": channel, "text": "pong"}); err != nil {
					return err
				}
			}
		}
	}
	return scanner.Err()
}
