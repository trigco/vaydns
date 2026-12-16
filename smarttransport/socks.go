package smarttransport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// ServeSocks is the client-side SOCKS5 listener (same addr the legacy
// engine exposes, so TUN/app wiring is unchanged when smart is on).
func ServeSocks(ctx context.Context, addr string, ep *Endpoint) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go handleSocksConn(conn, ep)
	}
}

func handleSocksConn(conn net.Conn, ep *Endpoint) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	greet := make([]byte, 2)
	if _, err := io.ReadFull(conn, greet); err != nil || greet[0] != 5 {
		return
	}
	methods := make([]byte, int(greet[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	conn.Write([]byte{5, 0})
	req, err := readSocksRequest(conn)
	if err != nil {
		return
	}
	st, err := ep.OpenStream()
	if err != nil {
		return
	}
	defer st.Close()
	st.WriteChunked(req, 100)
	// First downstream payload = SOCKS reply (may merge with data).
	buf := make([]byte, 4096)
	n, err := st.Read(buf)
	if err != nil || n < 2 {
		return
	}
	replyLen := socksReplyLen(buf[:n])
	if replyLen <= 0 || replyLen > n {
		replyLen = n
	}
	conn.Write(buf[:replyLen])
	conn.SetDeadline(time.Time{})
	if replyLen < n {
		conn.Write(buf[replyLen:n])
	}
	go func() {
		io.Copy(conn, st.Conn())
		conn.Close()
	}()
	io.Copy(st.Conn(), conn)
}

func readSocksRequest(r io.Reader) ([]byte, error) {
	head := make([]byte, 4)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	if head[0] != 5 {
		return nil, errors.New("smarttransport: bad socks version")
	}
	var addrLen int
	switch head[3] {
	case 1:
		addrLen = 4
	case 3:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(r, lb); err != nil {
			return nil, err
		}
		head = append(head, lb...)
		addrLen = int(lb[0])
	case 4:
		addrLen = 16
	default:
		return nil, fmt.Errorf("smarttransport: socks atyp %d", head[3])
	}
	rest := make([]byte, addrLen+2)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}
	return append(head, rest...), nil
}

func socksReplyLen(p []byte) int {
	if len(p) < 4 {
		return len(p)
	}
	switch p[3] {
	case 1:
		return 10
	case 3:
		if len(p) < 5 {
			return len(p)
		}
		return 5 + int(p[4]) + 2
	case 4:
		return 22
	}
	return len(p)
}

// dialFromSocksRequest is the direct-exit path (no upstream SOCKS):
// parse CONNECT, dial, synthesize success reply into the stream.
func dialFromSocksRequest(req []byte, st *Stream) (net.Conn, error) {
	if len(req) < 4 || req[1] != 1 {
		return nil, errors.New("smarttransport: only CONNECT")
	}
	var host string
	off := 4
	switch req[3] {
	case 1:
		if len(req) < 10 {
			return nil, errors.New("short request")
		}
		host = net.IP(req[4:8]).String()
		off = 8
	case 3:
		if len(req) < 5 || len(req) < 5+int(req[4])+2 {
			return nil, errors.New("short request")
		}
		host = string(req[5 : 5+int(req[4])])
		off = 5 + int(req[4])
	case 4:
		if len(req) < 22 {
			return nil, errors.New("short request")
		}
		host = net.IP(req[4:20]).String()
		off = 20
	default:
		return nil, errors.New("bad atyp")
	}
	port := int(req[off])<<8 | int(req[off+1])
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 10*time.Second)
	if err != nil {
		st.WriteChunked([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0}, 100)
		return nil, err
	}
	st.WriteChunked([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}, 100)
	return conn, nil
}
