package main

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func wsServer(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	return wsServerTLS(t, nil, serve)
}

func wsServerTLS(t *testing.T, cfg *tls.Config, serve func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	scheme := "ws"
	if cfg != nil {
		l = tls.NewListener(l, cfg)
		scheme = "wss"
	}
	go func() {
		c, e := l.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		_, e = r.ReadString('\n')
		if e != nil {
			return
		}
		key := ""
		for {
			line, e := r.ReadString('\n')
			if e != nil {
				return
			}
			if line == "\r\n" {
				break
			}
			if strings.HasPrefix(strings.ToLower(line), "sec-websocket-key:") {
				key = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
			}
		}
		sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		fmt.Fprintf(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(sum[:]))
		serve(c)
	}()
	return scheme + "://" + l.Addr().String() + "/"
}
func TestWSFragmentPing(t *testing.T) {
	url := wsServer(t, func(c net.Conn) {
		c.Write([]byte{2, 2, 'a', 'b', 0x89, 1, 'x'})
		var pong [7]byte
		io.ReadFull(c, pong[:])
		c.Write([]byte{0x80, 2, 'c', 'd'})
	})
	w, err := wsDial(t.Context(), url, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	b := make([]byte, 4)
	if _, err = io.ReadFull(w, b); err != nil || !bytes.Equal(b, []byte("abcd")) {
		t.Fatalf("%q %v", b, err)
	}
}
func TestWSRejectFrames(t *testing.T) {
	for _, frame := range [][]byte{{0x82, 0x80}, {0xc2, 0}, {0x83, 0}, {0x80, 0}, {0x09, 0}, {0x89, 126, 0, 126}, {0x82, 127, 0, 0, 0, 0, 0, 16, 0, 1}} {
		t.Run(fmt.Sprintf("%x", frame), func(t *testing.T) {
			url := wsServer(t, func(c net.Conn) { c.Write(frame) })
			w, err := wsDial(t.Context(), url, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer w.Close()
			if _, _, err = w.ReadMessage(); err == nil {
				t.Fatal("accepted invalid frame")
			}
		})
	}
}

// wsReadClient reads one masked client frame.
func wsReadClient(r io.Reader) (byte, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	if h[1]&0x80 == 0 {
		return 0, nil, fmt.Errorf("unmasked client frame")
	}
	n := uint64(h[1] & 127)
	switch n {
	case 126:
		var x [2]byte
		if _, err := io.ReadFull(r, x[:]); err != nil {
			return 0, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(x[:]))
	case 127:
		var x [8]byte
		if _, err := io.ReadFull(r, x[:]); err != nil {
			return 0, nil, err
		}
		n = binary.BigEndian.Uint64(x[:])
	}
	var mask [4]byte
	if _, err := io.ReadFull(r, mask[:]); err != nil {
		return 0, nil, err
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return 0, nil, err
	}
	for i := range p {
		p[i] ^= mask[i%4]
	}
	return h[0] & 15, p, nil
}

// wsEcho sends every binary frame back unmasked and answers a close.
func wsEcho(sizes chan<- int) func(net.Conn) {
	return func(c net.Conn) {
		for {
			op, p, err := wsReadClient(c)
			if err != nil {
				return
			}
			if sizes != nil {
				sizes <- len(p)
			}
			h := []byte{0x80 | op, 127}
			h = binary.BigEndian.AppendUint64(h, uint64(len(p)))
			if len(p) < 126 {
				h = []byte{0x80 | op, byte(len(p))}
			} else if len(p) <= 65535 {
				h = []byte{0x80 | op, 126, byte(len(p) >> 8), byte(len(p))}
			}
			c.Write(append(h, p...))
			if op == 8 {
				return
			}
		}
	}
}

func TestWSEchoChunkedAndClose(t *testing.T) {
	sizes := make(chan int, 16)
	w, err := wsDial(t.Context(), wsServer(t, wsEcho(sizes)), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	msg := bytes.Repeat([]byte("0123456789"), 20000)
	go w.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(w, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("echo mismatch: %v", err)
	}
	for _, want := range []int{65536, 65536, 65536, 3392} {
		if n := <-sizes; n != want {
			t.Fatalf("chunk %d, want %d", n, want)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("x")); err == nil {
		t.Fatal("write after close")
	}
	select {
	case n := <-sizes:
		if n != 0 {
			t.Fatalf("close payload %d", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no close frame")
	}
}

func TestWSConcurrentWriters(t *testing.T) {
	sizes := make(chan int, 200)
	w, err := wsDial(t.Context(), wsServer(t, func(c net.Conn) {
		for {
			_, p, err := wsReadClient(c)
			if err != nil {
				return
			}
			if len(p) > 0 {
				if !bytes.Equal(p, bytes.Repeat(p[:1], len(p))) {
					sizes <- -1
					return
				}
				sizes <- len(p)
			}
		}
	}), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				w.Write(bytes.Repeat([]byte{byte('a' + i)}, 1000))
			}
		}()
	}
	wg.Wait()
	for range 80 {
		select {
		case n := <-sizes:
			if n != 1000 {
				t.Fatalf("frame %d", n)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("frames missing")
		}
	}
}

func TestWSTLS(t *testing.T) {
	cert, _, err := loadOrCreateCert(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	url := wsServerTLS(t, &tls.Config{Certificates: []tls.Certificate{cert}}, wsEcho(nil))
	if _, err := wsDial(t.Context(), url, nil, nil); err == nil {
		t.Fatal("self-signed certificate accepted without a config")
	}
	url = wsServerTLS(t, &tls.Config{Certificates: []tls.Certificate{cert}}, wsEcho(nil))
	w, err := wsDial(t.Context(), url, nil, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	w.Write([]byte("hi"))
	b := make([]byte, 2)
	if _, err := io.ReadFull(w, b); err != nil || string(b) != "hi" {
		t.Fatalf("%q %v", b, err)
	}
}
