package quictransport

import (
	"context"
	"crypto/ecdh"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

// SOCKS5 client listener -> QUIC streams -> exit dial.
// TCP CONNECT per stream; UDP ASSOCIATE via QUIC datagrams
// (payload: "host:port\n" + datagram), enough for DNS.

func ServeSOCKS(ln net.Listener, conn *quic.Conn) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go handleSocks(c, conn)
	}
}

func readSocksAddr(buf []byte) (host string, rest []byte, ok bool) {
	if len(buf) < 1 {
		return "", nil, false
	}
	switch buf[0] {
	case 1:
		if len(buf) < 7 {
			return "", nil, false
		}
		return net.IP(buf[1:5]).String(), buf[5:], true
	case 3:
		l := int(buf[1])
		if len(buf) < 2+l+2 {
			return "", nil, false
		}
		return string(buf[2 : 2+l]), buf[2+l:], true
	case 4:
		if len(buf) < 19 {
			return "", nil, false
		}
		return net.IP(buf[1:17]).String(), buf[17:], true
	}
	return "", nil, false
}

func handleSocks(c net.Conn, conn *quic.Conn) {
	defer c.Close()
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil || n < 2 || buf[0] != 5 {
		return
	}
	c.Write([]byte{5, 0})
	n, err = c.Read(buf)
	if err != nil || n < 7 {
		return
	}
	cmd := buf[1]
	host, rest, ok := readSocksAddr(buf[3:n])
	if !ok || len(rest) < 2 {
		return
	}
	port := binary.BigEndian.Uint16(rest)
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	switch cmd {
	case 1: // CONNECT
		stream, err := conn.OpenStreamSync(context.Background())
		if err != nil {
			return
		}
		defer stream.Close()
		fmt.Fprintf(stream, "%s\n", target)
		c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		go io.Copy(stream, c)
		io.Copy(c, stream)
	case 3: // UDP ASSOCIATE
		udp, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			return
		}
		defer udp.Close()
		la := udp.LocalAddr().(*net.UDPAddr)
		reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, byte(la.Port >> 8), byte(la.Port)}
		c.Write(reply)
		var clientAddr net.Addr
		var mu sync.Mutex
		go func() { // QUIC datagrams -> UDP client
			for {
				d, err := conn.ReceiveDatagram(context.Background())
				if err != nil {
					return
				}
				i := strings.IndexByte(string(d), '\n')
				if i < 0 {
					continue
				}
				mu.Lock()
				ca := clientAddr
				mu.Unlock()
				if ca == nil {
					continue
				}
				// SOCKS UDP header: RSV2 FRAG1 ATYP1 addr port
				hdr := []byte{0, 0, 0, 1, 0, 0, 0, 0, 0, 53}
				udp.WriteTo(append(hdr, d[i+1:]...), ca)
			}
		}()
		ubuf := make([]byte, 2048)
		for {
			udp.SetReadDeadline(time.Now().Add(120 * time.Second))
			m, addr, err := udp.ReadFrom(ubuf)
			if err != nil {
				return
			}
			mu.Lock()
			clientAddr = addr
			mu.Unlock()
			if m < 10 {
				continue
			}
			// Parse SOCKS UDP header to find target + payload.
			h, rest2, ok := readSocksAddr(ubuf[3:m])
			if !ok || len(rest2) < 2 {
				continue
			}
			p := binary.BigEndian.Uint16(rest2)
			tgt := net.JoinHostPort(h, strconv.Itoa(int(p)))
			payload := append([]byte(tgt+"\n"), rest2[2:]...)
			conn.SendDatagram(payload)
		}
	}
}

// ServeExitListener accepts QUIC connections on one session
// PacketConn, requires profile-key auth, then serves streams and
// UDP datagrams. serverPriv nil = no auth (harness only).
func ServeExitListener(ln *quic.Listener, serverPriv *ecdh.PrivateKey) error {
	for {
		conn, err := ln.Accept(context.Background())
		if err != nil {
			return err
		}
		go serveExitConn(conn, serverPriv)
	}
}

func serveExitConn(conn *quic.Conn, serverPriv *ecdh.PrivateKey) {
	if serverPriv != nil {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil || !verifyAuth(stream, serverPriv) {
			conn.CloseWithError(1, "auth")
			return
		}
	}
	go func() { // UDP datagram exit
		for {
			d, err := conn.ReceiveDatagram(context.Background())
			if err != nil {
				return
			}
			go func(d []byte) {
				i := strings.IndexByte(string(d), '\n')
				if i < 0 {
					return
				}
				target := string(d[:i])
				up, err := net.DialTimeout("udp", target, 5*time.Second)
				if err != nil {
					return
				}
				defer up.Close()
				up.SetDeadline(time.Now().Add(10 * time.Second))
				up.Write(d[i+1:])
				rbuf := make([]byte, 2048)
				n, err := up.Read(rbuf)
				if err != nil {
					return
				}
				conn.SendDatagram(append([]byte(target+"\n"), rbuf[:n]...))
			}(d)
		}
	}()
	for {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go handleExit(stream)
	}
}

func handleExit(stream *quic.Stream) {
	defer stream.Close()
	buf := make([]byte, 256)
	n := 0
	for n < len(buf) {
		m, err := stream.Read(buf[n : n+1])
		if err != nil || m == 0 {
			return
		}
		n += m
		if buf[n-1] == '\n' {
			break
		}
	}
	target := string(buf[:n-1])
	up, err := net.DialTimeout("tcp", target, 15*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	go io.Copy(up, stream)
	io.Copy(stream, up)
}
