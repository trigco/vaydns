package main

import (
	"context"
	"crypto/ecdh"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"time"

	nq "github.com/net2share/vaydns/quictransport"
)

// Server: quictransport-server -mode server -domain quic.nitrogen.bond
//
//	-udp 127.0.0.1:5355 -privkey-file <same server key as legacy>
//
// Client (desktop test): quictransport-server -mode client -domain
//
//	quic.nitrogen.bond -resolvers 8.8.8.8:53,1.1.1.1:53 -key <pubhex>
//	-record TXT -socks 127.0.0.1:1080
func main() {
	mode := flag.String("mode", "client", "client|server")
	domain := flag.String("domain", "quic.nitrogen.bond", "tunnel subdomain")
	udp := flag.String("udp", "127.0.0.1:5355", "server UDP listen")
	privFile := flag.String("privkey-file", "", "server X25519 private key file (hex)")
	resolvers := flag.String("resolvers", "8.8.8.8:53", "comma resolvers host:port")
	key := flag.String("key", "", "profile server public key hex (client)")
	record := flag.String("record", "TXT", "TXT|NULL")
	socks := flag.String("socks", "127.0.0.1:1080", "client SOCKS listen")
	flag.Parse()

	switch *mode {
	case "server":
		if *privFile == "" {
			log.Fatal("server requires -privkey-file (no open proxy)")
		}
		raw, err := os.ReadFile(*privFile)
		if err != nil {
			log.Fatal(err)
		}
		privBytes, err := hex.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil {
			log.Fatal("privkey hex: ", err)
		}
		priv, err := ecdh.X25519().NewPrivateKey(privBytes)
		if err != nil {
			log.Fatal(err)
		}
		srv := nq.NewServer(nq.ServerConfig{
			Domain: *domain,
			OnSession: func(pc *nq.PacketConn) {
				ln, err := nq.Listen(pc)
				if err != nil {
					log.Print("listen: ", err)
					return
				}
				nq.ServeExitListener(ln, priv)
			},
		})
		addr, err := net.ResolveUDPAddr("udp", *udp)
		if err != nil {
			log.Fatal(err)
		}
		conn, err := net.ListenUDP("udp", addr)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("quictransport-server server %s on %s", *domain, *udp)
		go func() { // journal telemetry every 10s while active
			var pq, pa, pp int64
			for range time.Tick(10 * time.Second) {
				q, a, p, sessions := srv.Stats()
				if q > pq {
					avg := int64(0)
					if a > pa {
						avg = (p - pp) / (a - pa)
					}
					log.Printf("quic telemetry recvQps=%d respQps=%d avgPayload=%dB sessions=%d streams=%d dialErr=%d authFail=%d",
						(q-pq)/10, (a-pa)/10, avg, sessions,
						nq.Exit.Streams.Load(), nq.Exit.DialErrors.Load(), nq.Exit.AuthFails.Load())
				}
				pq, pa, pp = q, a, p
			}
		}()
		log.Fatal(srv.ServeUDP(conn))
	case "client":
		if *key == "" {
			log.Fatal("client requires -key <server pubkey hex>")
		}
		client, err := nq.NewClient(nq.ClientConfig{
			Domain: *domain, Record: *record,
			Resolvers: strings.Split(*resolvers, ","),
		})
		if err != nil {
			log.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		conn, err := nq.Dial(ctx, client.PC, nq.Addr("server"))
		if err != nil {
			log.Fatal("dial: ", err)
		}
		if err := nq.Authenticate(ctx, conn, *key); err != nil {
			log.Fatal("auth: ", err)
		}
		ln, err := net.Listen("tcp", *socks)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Fprintf(os.Stderr, "quictransport-server client SOCKS %s via %s %s\n", *socks, *domain, *record)
		log.Fatal(nq.ServeSOCKS(ln, conn))
	default:
		log.Fatal("mode client|server")
	}
}
