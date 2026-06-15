// Package proto defines the wire protocol between clients and the relay server.
// Every message is a length-prefixed JSON frame.
package proto

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
)

// Frame is the single message type used for all client↔server communication.
type Frame struct {
	Type string `json:"type"`

	// register
	Username  string `json:"username,omitempty"`
	PublicKey string `json:"public_key,omitempty"`

	// relay (handshake bytes and chat messages share the same field)
	To    string `json:"to,omitempty"`
	From  string `json:"from,omitempty"`
	Data  string `json:"data,omitempty"`   // base64-encoded ciphertext; opaque to the server
	DHKey string `json:"dh_key,omitempty"` // base64 sender's current DH ratchet public key

	// error / ok
	Msg string `json:"msg,omitempty"`
}

func Read(conn net.Conn) (*Frame, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > 1<<20 {
		return nil, fmt.Errorf("frame too large: %d bytes", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	var f Frame
	if err := json.Unmarshal(buf, &f); err != nil {
		return nil, err
	}
	return &f, nil
}

func Write(conn net.Conn, f Frame) error {
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if _, err := conn.Write(hdr[:]); err != nil {
		return err
	}
	_, err = conn.Write(data)
	return err
}
