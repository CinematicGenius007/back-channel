package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const wsMax = 1 << 20

// wsRefused is a server answering the upgrade with something other than 101. Only the
// status code is kept: nothing the server wrote is shown or logged.
type wsRefused struct{ status int }

func (e *wsRefused) Error() string {
	return fmt.Sprintf("websocket upgrade refused (HTTP %d)", e.status)
}

type wsConn struct {
	net.Conn
	r       *bufio.Reader
	mu      sync.Mutex
	closed  bool
	pending []byte
}

func wsDial(ctx context.Context, rawURL string, header map[string]string, tlsCfg *tls.Config) (*wsConn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if (u.Scheme != "ws" && u.Scheme != "wss") || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("invalid websocket URL")
	}
	for k, v := range header {
		if k == "" || strings.ContainsAny(k, "\r\n: \t") || strings.ContainsAny(v, "\r\n") {
			return nil, fmt.Errorf("invalid header")
		}
		switch strings.ToLower(k) {
		case "host", "upgrade", "connection", "sec-websocket-key", "sec-websocket-version", "sec-websocket-extensions", "sec-websocket-protocol":
			return nil, fmt.Errorf("reserved header")
		}
	}
	addr := u.Host
	if u.Port() == "" {
		port := "80"
		if u.Scheme == "wss" {
			port = "443"
		}
		addr = net.JoinHostPort(u.Hostname(), port)
	}
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()
	rawConn := c
	stop := context.AfterFunc(ctx, func() { rawConn.Close() })
	defer stop()
	if u.Scheme == "wss" {
		cfg := &tls.Config{}
		if tlsCfg != nil {
			cfg = tlsCfg.Clone()
		}
		if cfg.ServerName == "" {
			cfg.ServerName = u.Hostname()
		}
		tc := tls.Client(c, cfg)
		if err = tc.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		c = tc
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(nonce[:])
	target := u.RequestURI()
	if target == "" {
		target = "/"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n", target, u.Host, key)
	for k, v := range header {
		fmt.Fprintf(&b, "%s: %s\r\n", k, v)
	}
	b.WriteString("\r\n")
	if _, err = io.WriteString(c, b.String()); err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(c, maxHTTPLine)
	line, err := readHTTPLine(br, maxHTTPLine)
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(line)
	if len(fields) < 2 || fields[0] != "HTTP/1.1" || fields[1] != "101" {
		status := 0
		if len(fields) >= 2 {
			status, _ = strconv.Atoi(fields[1])
		}
		return nil, &wsRefused{status}
	}
	h, err := readHTTPHeaders(br)
	if err != nil {
		return nil, err
	}
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	if h["sec-websocket-accept"] != base64.StdEncoding.EncodeToString(sum[:]) || !wsToken(h["upgrade"], "websocket") || !wsToken(h["connection"], "upgrade") || h["sec-websocket-extensions"] != "" || h["sec-websocket-protocol"] != "" {
		return nil, fmt.Errorf("invalid websocket upgrade")
	}
	ok = true
	return &wsConn{Conn: c, r: br}, nil
}
func wsToken(s, want string) bool {
	for _, v := range strings.Split(s, ",") {
		if strings.EqualFold(strings.TrimSpace(v), want) {
			return true
		}
	}
	return false
}
func (w *wsConn) writeFrame(op byte, p []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return net.ErrClosed
	}
	if op == 8 {
		w.closed = true
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	h := []byte{0x80 | op}
	n := len(p)
	if n < 126 {
		h = append(h, 0x80|byte(n))
	} else if n <= 65535 {
		h = append(h, 0xfe, byte(n>>8), byte(n))
	} else {
		h = append(h, 0xff)
		var v [8]byte
		binary.BigEndian.PutUint64(v[:], uint64(n))
		h = append(h, v[:]...)
	}
	h = append(h, mask[:]...)
	data := make([]byte, len(h)+n)
	copy(data, h)
	for i, v := range p {
		data[len(h)+i] = v ^ mask[i%4]
	}
	for len(data) > 0 {
		n, err := w.Conn.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
func (w *wsConn) WriteMessage(op byte, data []byte) error {
	if op != 1 && op != 2 && op != 8 && op != 9 && op != 10 {
		return fmt.Errorf("invalid opcode")
	}
	if (op >= 8 && len(data) > 125) || len(data) > wsMax {
		return fmt.Errorf("message too large")
	}
	return w.writeFrame(op, data)
}
func (w *wsConn) Ping() error { return w.WriteMessage(9, nil) }
func (w *wsConn) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > 65536 {
			n = 65536
		}
		if err := w.WriteMessage(2, p[:n]); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}
func (w *wsConn) ReadMessage() (byte, []byte, error) {
	op, data, err := w.readMessage()
	if err != nil {
		// After any error the stream position is unknown: drop the connection.
		w.Close()
	}
	return op, data, err
}

func (w *wsConn) readMessage() (byte, []byte, error) {
	var result []byte
	var typ byte
	for {
		var h [2]byte
		if _, err := io.ReadFull(w.r, h[:]); err != nil {
			return 0, nil, err
		}
		fin := h[0]&128 != 0
		op := h[0] & 15
		if h[0]&0x70 != 0 || h[1]&128 != 0 {
			return 0, nil, fmt.Errorf("invalid websocket frame")
		}
		n := uint64(h[1] & 127)
		if n == 126 {
			var x [2]byte
			if _, err := io.ReadFull(w.r, x[:]); err != nil {
				return 0, nil, err
			}
			n = uint64(binary.BigEndian.Uint16(x[:]))
			if n < 126 {
				return 0, nil, fmt.Errorf("invalid length")
			}
		} else if n == 127 {
			var x [8]byte
			if _, err := io.ReadFull(w.r, x[:]); err != nil {
				return 0, nil, err
			}
			n = binary.BigEndian.Uint64(x[:])
			if n < 65536 || n>>63 != 0 {
				return 0, nil, fmt.Errorf("invalid length")
			}
		}
		if op >= 8 {
			if !fin || n > 125 || (op != 8 && op != 9 && op != 10) {
				return 0, nil, fmt.Errorf("invalid control frame")
			}
		} else {
			if op == 0 {
				if typ == 0 {
					return 0, nil, fmt.Errorf("unexpected continuation")
				}
			} else if op == 1 || op == 2 {
				if typ != 0 {
					return 0, nil, fmt.Errorf("unexpected data frame")
				}
				typ = op
			} else {
				return 0, nil, fmt.Errorf("invalid opcode")
			}
			if n > wsMax-uint64(len(result)) {
				return 0, nil, fmt.Errorf("message too large")
			}
		}
		p := make([]byte, int(n))
		if _, err := io.ReadFull(w.r, p); err != nil {
			return 0, nil, err
		}
		switch op {
		case 8:
			if len(p) == 1 {
				return 0, nil, fmt.Errorf("invalid close")
			}
			_ = w.writeFrame(8, p)
			return 0, nil, io.EOF
		case 9:
			if err := w.WriteMessage(10, p); err != nil {
				return 0, nil, err
			}
			continue
		case 10:
			continue
		}
		result = append(result, p...)
		if fin {
			return typ, result, nil
		}
	}
}
func (w *wsConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(w.pending) == 0 {
		op, data, err := w.ReadMessage()
		if err != nil {
			return 0, err
		}
		if op != 2 {
			return 0, fmt.Errorf("expected binary message")
		}
		w.pending = data
	}
	n := copy(p, w.pending)
	w.pending = w.pending[n:]
	return n, nil
}

// Close sends a close frame once and closes the socket. The write deadline is set
// before taking the write lock, so a writer stuck on a dead peer cannot block it.
func (w *wsConn) Close() error {
	_ = w.Conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_ = w.writeFrame(8, nil)
	return w.Conn.Close()
}
