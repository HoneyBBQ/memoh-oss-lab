package notiftest

import (
	"bufio"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// SMTPServerOptions configures optional fault injection on a loopback test SMTP server.
type SMTPServerOptions struct {
	RCPTReply  string
	DATAReply  string
	DropOnRCPT bool
}

// SMTPServer is a thread-safe loopback SMTP server capturing raw RFC 5322 message payloads.
type SMTPServer struct {
	Host string
	Port int

	opts SMTPServerOptions
	mu   sync.Mutex
	msgs []string
}

// StartSMTPServer listens on an ephemeral loopback TCP port, serves SMTP sessions in the background,
// and closes the listener automatically when tb finishes.
func StartSMTPServer(tb testing.TB, opts SMTPServerOptions) *SMTPServer {
	tb.Helper()

	var lc net.ListenConfig
	ln, err := lc.Listen(tb.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("listen loopback SMTP: %v", err)
	}
	tb.Cleanup(func() { _ = ln.Close() })

	addrHost, addrPort, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		tb.Fatalf("split loopback SMTP addr: %v", err)
	}
	portNum, err := strconv.Atoi(addrPort)
	if err != nil {
		tb.Fatalf("parse loopback SMTP port: %v", err)
	}

	srv := &SMTPServer{
		Host: addrHost,
		Port: portNum,
		opts: opts,
	}
	go srv.acceptLoop(ln)
	return srv
}

// Messages returns a snapshot copy of all raw RFC 5322 payloads received by the server.
func (s *SMTPServer) Messages() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.msgs)
}

func (s *SMTPServer) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *SMTPServer) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	_, _ = conn.Write([]byte("220 localhost ESMTP ready\r\n"))

	inData := false
	var cur strings.Builder

	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		if inData {
			inData = s.handleDataLine(conn, line, &cur)
			continue
		}
		nextData, done := s.handleCommand(conn, line)
		if done {
			return
		}
		inData = nextData
	}
}

func (s *SMTPServer) handleDataLine(conn net.Conn, line string, cur *strings.Builder) bool {
	if line == ".\r\n" || line == ".\n" {
		s.mu.Lock()
		s.msgs = append(s.msgs, cur.String())
		s.mu.Unlock()
		cur.Reset()
		_, _ = conn.Write([]byte("250 2.0.0 queued\r\n"))
		return false
	}
	if strings.HasPrefix(line, "..") {
		line = line[1:]
	}
	cur.WriteString(line)
	return true
}

func (s *SMTPServer) handleCommand(conn net.Conn, line string) (bool, bool) {
	upper := strings.ToUpper(strings.TrimSpace(line))
	switch {
	case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
		_, _ = conn.Write([]byte("250-localhost\r\n250 8BITMIME\r\n"))
	case strings.HasPrefix(upper, "MAIL FROM:"), strings.HasPrefix(upper, "RSET"), strings.HasPrefix(upper, "NOOP"):
		_, _ = conn.Write([]byte("250 2.1.0 OK\r\n"))
	case strings.HasPrefix(upper, "RCPT TO:"):
		if s.opts.DropOnRCPT {
			return false, true
		}
		reply := s.opts.RCPTReply
		if reply == "" {
			reply = "250 2.1.5 OK\r\n"
		}
		_, _ = conn.Write([]byte(reply))
	case upper == "DATA":
		if s.opts.DATAReply != "" {
			_, _ = conn.Write([]byte(s.opts.DATAReply))
			return false, false
		}
		_, _ = conn.Write([]byte("354 End data with <CR><LF>.<CR><LF>\r\n"))
		return true, false
	case strings.HasPrefix(upper, "QUIT"):
		_, _ = conn.Write([]byte("221 2.0.0 Bye\r\n"))
		return false, true
	default:
		_, _ = conn.Write([]byte("250 OK\r\n"))
	}
	return false, false
}
