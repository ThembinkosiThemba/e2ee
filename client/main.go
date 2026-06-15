package main

import (
	"bufio"
	"encoding/base64"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"

	e2crypto "e2ee/crypto"
	"e2ee/proto"
)

// srv wraps the relay server connection with a write mutex so the stdin
// goroutine and the handshake path don't race on writes.
type srv struct {
	conn    net.Conn
	writeMu sync.Mutex
}

func (s *srv) send(f proto.Frame) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return proto.Write(s.conn, f)
}

func main() {
	name := flag.String("name", "", "your username")
	serverAddr := flag.String("server", "localhost:8080", "relay server address")
	connectTo := flag.String("connect", "", "peer username to connect to")
	flag.Parse()

	if *name == "" {
		log.Fatal("-name is required")
	}

	identity, err := e2crypto.GenerateKeyPair()
	if err != nil {
		log.Fatal("keygen:", err)
	}

	conn, err := net.Dial("tcp", *serverAddr)
	if err != nil {
		log.Fatal("connect to server:", err)
	}
	defer conn.Close()
	server := &srv{conn: conn}

	incoming := make(chan *proto.Frame, 16)
	go func() {
		for {
			f, err := proto.Read(conn)
			if err != nil {
				close(incoming)
				return
			}
			incoming <- f
		}
	}()

	pubB64 := base64.StdEncoding.EncodeToString(identity.Public[:])
	server.send(proto.Frame{Type: "register", Username: *name, PublicKey: pubB64})
	expect(incoming, "ok")
	fmt.Printf("[*] registered as %q\n", *name)

	var (
		sessionKey   []byte
		peerName     string
		ownEphemeral *e2crypto.KeyPair
		peerPub      [32]byte
		initiator    = *connectTo != ""
	)

	if initiator {
		peerName = *connectTo

		server.send(proto.Frame{Type: "lookup", Username: peerName})
		f := expect(incoming, "lookup_ok")
		fmt.Printf("[*] found peer %s\n", f.Username)

		ownEphemeral, _ = e2crypto.GenerateKeyPair()
		server.send(proto.Frame{
			Type: "relay",
			To:   peerName,
			Data: base64.StdEncoding.EncodeToString(ownEphemeral.Public[:]),
		})
		fmt.Printf("[*] sent handshake to %s, waiting for reply...\n", peerName)

		f = expect(incoming, "relay")
		sessionKey, peerPub = doHandshake(ownEphemeral, f.Data)

	} else {
		fmt.Printf("[*] waiting for someone to connect...\n")

		f := expect(incoming, "relay")
		peerName = f.From

		// Decode peer's ephemeral key — this becomes their initial DH ratchet key.
		raw, _ := base64.StdEncoding.DecodeString(f.Data)
		copy(peerPub[:], raw)

		ownEphemeral, _ = e2crypto.GenerateKeyPair()
		server.send(proto.Frame{
			Type: "relay",
			To:   peerName,
			Data: base64.StdEncoding.EncodeToString(ownEphemeral.Public[:]),
		})
		sessionKey, _ = doHandshake(ownEphemeral, f.Data)
		fmt.Printf("[*] %s connected\n", peerName)
	}

	// Initialise the Double Ratchet.
	// Initiator already has peerPub so it can do the first DH step immediately.
	// Responder uses their handshake keypair as the starting DH key; the first
	// incoming message will trigger their first DH ratchet step.
	var dr *e2crypto.DoubleRatchet
	if initiator {
		dr, err = e2crypto.InitInitiator(sessionKey, peerPub)
		if err != nil {
			log.Fatal("init ratchet:", err)
		}
	} else {
		dr = e2crypto.InitResponder(sessionKey, *ownEphemeral)
	}

	fmt.Println("[*] secure channel established (Double Ratchet active) — type to chat")
	fmt.Println(strings.Repeat("-", 50))
	chatLoop(server, dr, *name, peerName, incoming)
}

// doHandshake performs ECDH with the peer's ephemeral key and derives the root session key.
// Returns (sessionKey, peerPub).
func doHandshake(ownEphemeral *e2crypto.KeyPair, peerPubB64 string) ([]byte, [32]byte) {
	raw, err := base64.StdEncoding.DecodeString(peerPubB64)
	if err != nil {
		log.Fatal("decode peer pub:", err)
	}
	var peerPub [32]byte
	copy(peerPub[:], raw)

	shared, err := e2crypto.ECDH(ownEphemeral.Private, peerPub)
	if err != nil {
		log.Fatal("ecdh:", err)
	}
	sk, err := e2crypto.DeriveKey(shared)
	if err != nil {
		log.Fatal("derive key:", err)
	}
	return sk, peerPub
}

func chatLoop(server *srv, dr *e2crypto.DoubleRatchet, name, peer string, incoming <-chan *proto.Frame) {
	// Receive goroutine: each message arrives with the sender's current DH ratchet key.
	// When that key changes the Double Ratchet performs a DH ratchet step automatically.
	go func() {
		for f := range incoming {
			if f.Type != "relay" {
				continue
			}
			dhRaw, err := base64.StdEncoding.DecodeString(f.DHKey)
			if err != nil || len(dhRaw) != 32 {
				fmt.Println("[!] missing or malformed DH key in frame")
				continue
			}
			var theirDH [32]byte
			copy(theirDH[:], dhRaw)

			ciphertext, _ := base64.StdEncoding.DecodeString(f.Data)
			plaintext, err := dr.Decrypt(theirDH, ciphertext)
			if err != nil {
				fmt.Printf("\r[!] decrypt failed: %v\n[%s] ", err, name)
				continue
			}
			fmt.Printf("\r[%s] %s\n[%s] ", f.From, plaintext, name)
		}
		fmt.Println("\n[!] disconnected from server")
		os.Exit(0)
	}()

	scanner := bufio.NewScanner(os.Stdin)
	fmt.Printf("[%s] ", name)
	for scanner.Scan() {
		text := strings.TrimSpace(scanner.Text())
		if text == "" {
			fmt.Printf("[%s] ", name)
			continue
		}
		dhPub, ciphertext, err := dr.Encrypt([]byte(text))
		if err != nil {
			fmt.Printf("\r[!] cannot send yet: %v\n[%s] ", err, name)
			continue
		}
		server.send(proto.Frame{
			Type:  "relay",
			To:    peer,
			DHKey: base64.StdEncoding.EncodeToString(dhPub[:]),
			Data:  base64.StdEncoding.EncodeToString(ciphertext),
		})
		fmt.Printf("[%s] ", name)
	}
}

func expect(ch <-chan *proto.Frame, t string) *proto.Frame {
	f, ok := <-ch
	if !ok {
		log.Fatalf("server disconnected while waiting for %q", t)
	}
	if f.Type == "error" {
		log.Fatalf("server error: %s", f.Msg)
	}
	if t != "" && f.Type != t {
		log.Fatalf("expected %q frame, got %q", t, f.Type)
	}
	return f
}
