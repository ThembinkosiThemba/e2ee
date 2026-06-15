package main

import (
	"encoding/base64"
	"encoding/hex"
	"log"
	"net"
	"sync"

	"e2ee/proto"
)

type peer struct {
	conn    net.Conn
	writeMu sync.Mutex
	name    string
	pubKey  string
}

func (p *peer) send(f proto.Frame) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	return proto.Write(p.conn, f)
}

var (
	peersMu sync.RWMutex
	peers   = map[string]*peer{}
)

func main() {
	ln, err := net.Listen("tcp", ":8080")
	if err != nil {
		log.Fatal(err)
	}
	log.Println("relay server listening on :8080")
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Println("accept:", err)
			continue
		}
		go handle(conn)
	}
}

func handle(conn net.Conn) {
	defer conn.Close()
	p := &peer{conn: conn}

	for {
		f, err := proto.Read(conn)
		if err != nil {
			if p.name != "" {
				log.Printf("[DISCONNECT] %s left", p.name)
				peersMu.Lock()
				delete(peers, p.name)
				peersMu.Unlock()
			}
			return
		}

		switch f.Type {
		case "register":
			p.name = f.Username
			p.pubKey = f.PublicKey
			peersMu.Lock()
			peers[f.Username] = p
			peersMu.Unlock()
			log.Printf("[REGISTER]  %s joined", f.Username)
			p.send(proto.Frame{Type: "ok"})

		case "lookup":
			peersMu.RLock()
			target, ok := peers[f.Username]
			peersMu.RUnlock()
			if !ok {
				log.Printf("[LOOKUP]    %s looked up %q — not found", p.name, f.Username)
				p.send(proto.Frame{Type: "error", Msg: "user not found"})
				continue
			}
			log.Printf("[LOOKUP]    %s looked up %s", p.name, f.Username)
			p.send(proto.Frame{Type: "lookup_ok", Username: target.name, PublicKey: target.pubKey})

		case "relay":
			peersMu.RLock()
			target, ok := peers[f.To]
			peersMu.RUnlock()
			if !ok {
				p.send(proto.Frame{Type: "error", Msg: "recipient not connected"})
				continue
			}

			// Decode from base64 so we can log the real byte count and a hex preview.
			// The server has no key — this is as far as it can see.
			raw, _ := base64.StdEncoding.DecodeString(f.Data)
			preview := hex.EncodeToString(raw)
			if len(preview) > 16 {
				preview = preview[:16] + "..."
			}
			log.Printf("[RELAY]     %-10s → %-10s | %3d bytes | %s  ← cannot decrypt",
				p.name, f.To, len(raw), preview)

			target.send(proto.Frame{Type: "relay", From: p.name, Data: f.Data, DHKey: f.DHKey})
		}
	}
}
