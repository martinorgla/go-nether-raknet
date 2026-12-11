package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/df-mc/go-nethernet"
	"github.com/df-mc/go-nethernet/discovery"
)

const (
	testServerID = 42
	testClientID = 0x1122334455667788
	testNonce    = 0xabcdef
)

// sealDiscoveryPayload encrypts and signs a decrypted discovery payload, like the game does.
func sealDiscoveryPayload(payload []byte) []byte {
	block, _ := aes.NewCipher(discoveryKey[:])
	pad := aes.BlockSize - len(payload)%aes.BlockSize
	pt := append(bytes.Clone(payload), bytes.Repeat([]byte{byte(pad)}, pad)...)
	ct := make([]byte, len(pt))
	for i := 0; i < len(pt); i += aes.BlockSize {
		block.Encrypt(ct[i:i+aes.BlockSize], pt[i:i+aes.BlockSize])
	}
	mac := hmac.New(sha256.New, discoveryKey[:])
	mac.Write(payload)
	return append(mac.Sum(nil), ct...)
}

type signalRecorder struct {
	mu      sync.Mutex
	signals []*nethernet.Signal
}

func (r *signalRecorder) NotifySignal(s *nethernet.Signal) bool {
	r.mu.Lock()
	r.signals = append(r.signals, s)
	r.mu.Unlock()
	return true
}

func (r *signalRecorder) get(i int) *nethernet.Signal {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.signals[i]
}

func (r *signalRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.signals)
}

// testLAN runs a lanListener and a UDP socket standing in for a console.
type testLAN struct {
	t      *testing.T
	l      *lanListener
	r      *signalRecorder
	client net.PacketConn
}

func newTestLAN(t *testing.T) *testLAN {
	t.Helper()
	l, err := listenLAN("127.0.0.1:0", testServerID, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	r := &signalRecorder{}
	l.Notify(r)
	client, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return &testLAN{t: t, l: l, r: r, client: client}
}

func (c *testLAN) send(b []byte) {
	c.t.Helper()
	if _, err := c.client.WriteTo(b, c.l.LocalAddr()); err != nil {
		c.t.Fatal(err)
	}
}

// read returns the next packet the listener sent to the client, or nil after the timeout.
func (c *testLAN) read(timeout time.Duration) discovery.Packet {
	c.t.Helper()
	_ = c.client.SetReadDeadline(time.Now().Add(timeout))
	b := make([]byte, 65535)
	n, _, err := c.client.ReadFrom(b)
	if err != nil {
		return nil
	}
	pk, sender, err := discovery.Unmarshal(b[:n])
	if err != nil {
		c.t.Fatal(err)
	}
	if sender != testServerID {
		c.t.Fatalf("packet from sender %d", sender)
	}
	return pk
}

func offer(id uint64) string {
	return (&nethernet.Signal{Type: nethernet.SignalTypeOffer, ConnectionID: id, Data: "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\n"}).String()
}

func reliable(sequence uint64, data string) []byte {
	return discovery.Marshal(&discovery.ReliablePacket{
		RecipientID: testServerID,
		Nonce:       testNonce,
		Sequence:    sequence,
		SenderID:    testClientID,
		Message:     discovery.MessagePacket{RecipientID: testServerID, Data: data},
	}, testClientID)
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); !cond(); {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestOpenDiscoveryPayload(t *testing.T) {
	raw := discovery.Marshal(&discovery.RequestPacket{}, testClientID)
	payload, err := openDiscoveryPayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sealDiscoveryPayload(payload), raw) {
		t.Fatal("sealDiscoveryPayload does not match discovery.Marshal")
	}
	raw[len(raw)-1] ^= 1
	if _, err := openDiscoveryPayload(raw); err == nil {
		t.Fatal("expected an error for a corrupted packet")
	}
}

// TestReliableSignal checks that every reliable packet from a console is acknowledged, repeats
// included, and that its signal is handled once.
func TestReliableSignal(t *testing.T) {
	c := newTestLAN(t)
	for range 3 {
		c.send(reliable(4, offer(99)))
		ack, ok := c.read(time.Second).(*discovery.AcknowledgementPacket)
		if !ok || ack.RecipientID != testClientID || ack.Nonce != testNonce || ack.Sequence != 4 {
			t.Fatalf("unexpected acknowledgement: %#v", ack)
		}
	}
	waitFor(t, func() bool { return c.r.count() == 1 })
	s := c.r.get(0)
	if s.Type != nethernet.SignalTypeOffer || s.ConnectionID != 99 || s.NetworkID != strconv.FormatUint(testClientID, 10) {
		t.Fatalf("unexpected signal: %+v", s)
	}

	// A new sequence number is a new message.
	c.send(reliable(5, offer(100)))
	c.read(time.Second)
	waitFor(t, func() bool { return c.r.count() == 2 })
}

// TestSignalReliable checks that signals to a console from 1.26.70 on are sent in reliable packets
// that are repeated until acknowledged.
func TestSignalReliable(t *testing.T) {
	c := newTestLAN(t)
	c.send(reliable(1, offer(99)))
	c.read(time.Second) // acknowledgement

	answer := &nethernet.Signal{Type: nethernet.SignalTypeAnswer, ConnectionID: 99, Data: "v=0", NetworkID: strconv.FormatUint(testClientID, 10)}
	if err := c.l.Signal(context.Background(), answer); err != nil {
		t.Fatal(err)
	}
	var first *discovery.ReliablePacket
	for i := range 2 {
		pk, ok := c.read(time.Second).(*discovery.ReliablePacket)
		if !ok {
			t.Fatalf("packet %d is not reliable: %#v", i, pk)
		}
		if pk.RecipientID != testClientID || pk.SenderID != testServerID || pk.Sequence == 0 || pk.Message.Data != answer.String() {
			t.Fatalf("unexpected reliable packet: %#v", pk)
		}
		if first != nil && (pk.Nonce != first.Nonce || pk.Sequence != first.Sequence) {
			t.Fatal("repeat differs from the first packet")
		}
		first = pk
	}
	c.send(discovery.Marshal(&discovery.AcknowledgementPacket{RecipientID: testServerID, Nonce: first.Nonce, Sequence: first.Sequence}, testClientID))
	// Drain a repeat that may have been sent before the acknowledgement arrived.
	c.read(150 * time.Millisecond)
	if pk := c.read(700 * time.Millisecond); pk != nil {
		t.Fatalf("packet repeated after acknowledgement: %#v", pk)
	}
}

func TestReliableInvalid(t *testing.T) {
	c := newTestLAN(t)
	cases := map[string][]byte{
		"sequence 0": reliable(0, offer(1)),
		"sender ID mismatch": discovery.Marshal(&discovery.ReliablePacket{
			RecipientID: testServerID, Nonce: testNonce, Sequence: 1, SenderID: 7,
			Message: discovery.MessagePacket{RecipientID: testServerID, Data: offer(1)},
		}, testClientID),
	}
	for name, b := range cases {
		if err := c.l.handlePacket(b, c.client.LocalAddr()); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	// Every truncation must be rejected without panicking.
	payload, err := openDiscoveryPayload(reliable(1, offer(1)))
	if err != nil {
		t.Fatal(err)
	}
	for n := 4; n < len(payload)-len(offer(1)); n++ {
		p := bytes.Clone(payload[:n])
		binary.LittleEndian.PutUint16(p, uint16(n))
		_ = c.l.handlePacket(sealDiscoveryPayload(p), c.client.LocalAddr())
	}
	if n := c.r.count(); n != 0 {
		t.Fatalf("invalid packets produced %d signals", n)
	}
}

func TestUnknownPacketID(t *testing.T) {
	c := newTestLAN(t)
	payload, err := openDiscoveryPayload(discovery.Marshal(&discovery.RequestPacket{}, testClientID))
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint16(payload[2:], 9)
	err = c.l.handlePacket(sealDiscoveryPayload(payload), c.client.LocalAddr())
	if err == nil || !strings.Contains(err.Error(), "unknown packet ID: 9") {
		t.Fatalf("unexpected error: %v", err)
	}
}
