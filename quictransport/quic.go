package quictransport

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"time"

	"github.com/quic-go/quic-go"
)

func ServerTLS() (*tls.Config, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	tmpl := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "nitrogen-quic"}, NotBefore: time.Now(), NotAfter: time.Now().Add(24 * time.Hour), DNSNames: []string{"nitrogen-quic"}}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"nitrogen-quic"}}, nil
}

func ClientTLS() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"nitrogen-quic"}, ServerName: "nitrogen-quic"}
}

func QUICConfig() *quic.Config {
	return &quic.Config{
		MaxIncomingStreams:             256,
		MaxStreamReceiveWindow:         1 << 20,
		MaxConnectionReceiveWindow:     8 << 20,
		InitialStreamReceiveWindow:     512 << 10,
		InitialConnectionReceiveWindow: 2 << 20,
		MaxIdleTimeout:                 60 * time.Second,
		KeepAlivePeriod:                10 * time.Second,
		EnableDatagrams:                true, // SOCKS UDP ASSOCIATE (DNS)
	}
}

func Listen(pc net.PacketConn) (*quic.Listener, error) {
	tlsConf, err := ServerTLS()
	if err != nil {
		return nil, err
	}
	tr := &quic.Transport{Conn: pc}
	return tr.Listen(tlsConf, QUICConfig())
}

func Dial(ctx context.Context, pc net.PacketConn, remote net.Addr) (*quic.Conn, error) {
	tr := &quic.Transport{Conn: pc}
	return tr.Dial(ctx, remote, ClientTLS(), QUICConfig())
}
