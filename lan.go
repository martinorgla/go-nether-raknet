package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/df-mc/go-nethernet"
	"github.com/df-mc/go-nethernet/discovery"
)

// lanListener answers LAN discovery and carries NetherNet signaling on UDP port 7551, like
// discovery.Listener, whose packet types it uses. It owns the socket so that the bridge sees the
// decrypted bytes of every packet and can log those it does not understand: each Bedrock release
// may change LAN discovery, as 1.26.70 did by sending signals in reliable packets (ID 3) that must be
// acknowledged (ID 4).
type lanListener struct {
	conn      net.PacketConn
	networkID uint64
	log       *slog.Logger

	serverData atomic.Pointer[[]byte]

	addressesMu sync.Mutex
	addresses   map[uint64]lanPeer

	notifiersMu sync.RWMutex
	notifyCount uint32
	notifiers   map[uint32]nethernet.Notifier

	// nonce and sequence identify each reliable packet sent.
	nonce    uint64
	sequence atomic.Uint64
	// pending holds the reliable packets sent that are not acknowledged yet.
	pending sync.Map
	// received holds when each reliable packet first arrived, to handle its repeats only once.
	receivedMu sync.Mutex
	received   map[reliableKey]time.Time

	ctx    context.Context
	cancel context.CancelCauseFunc
	closed chan struct{}
	once   sync.Once
}

type lanPeer struct {
	addr net.Addr
	// version is the discovery version in the last packet of the peer. Peers from 1.26.70 on
	// write 1 and are sent signals in reliable packets.
	version uint64
	t       time.Time
}

// reliableKey identifies a reliable packet exchanged with a peer.
type reliableKey struct {
	peer, nonce, sequence uint64
}

const (
	// peerLifetime is how long a client is remembered after its last packet.
	peerLifetime = time.Minute
	// receivedLifetime is how long a reliable packet is remembered to drop its repeats.
	receivedLifetime = 15 * time.Second
	// maxReceived bounds the reliable packets remembered at once.
	maxReceived = 1024
)

// resendDelays are the waits before each repeat of an unacknowledged reliable packet, as vanilla does.
var resendDelays = [...]time.Duration{
	100 * time.Millisecond,
	200 * time.Millisecond,
	400 * time.Millisecond,
	500 * time.Millisecond,
	500 * time.Millisecond,
	500 * time.Millisecond,
	500 * time.Millisecond,
}

func listenLAN(addr string, networkID uint64, log *slog.Logger) (*lanListener, error) {
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, err
	}
	l := &lanListener{
		conn:      conn,
		networkID: networkID,
		log:       log,
		addresses: make(map[uint64]lanPeer),
		notifiers: make(map[uint32]nethernet.Notifier),
		nonce:     rand.Uint64(),
		received:  make(map[reliableKey]time.Time),
		closed:    make(chan struct{}),
	}
	l.ctx, l.cancel = context.WithCancelCause(context.Background())
	go l.listen()
	go l.expire()
	return l, nil
}

// LocalAddr returns the address the listener reads packets on.
func (l *lanListener) LocalAddr() net.Addr { return l.conn.LocalAddr() }

// ServerData sets the world card returned to clients searching for LAN games.
func (l *lanListener) ServerData(d *discovery.ServerData) {
	b, err := d.MarshalBinary()
	if err != nil {
		l.log.Error("marshal server data", "err", err)
		return
	}
	l.serverData.Store(&b)
}

// PongData is part of nethernet.Signaling. The bridge sets the world card through ServerData.
func (l *lanListener) PongData([]byte) {}

// Signal sends a signal to the client with the network ID of the signal: in a reliable packet if
// the client supports them, otherwise in a single message packet.
func (l *lanListener) Signal(ctx context.Context, signal *nethernet.Signal) error {
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-l.closed:
		return net.ErrClosed
	default:
	}
	networkID, err := strconv.ParseUint(signal.NetworkID, 10, 64)
	if err != nil {
		return fmt.Errorf("parse network ID: %w", err)
	}
	l.addressesMu.Lock()
	peer, ok := l.addresses[networkID]
	l.addressesMu.Unlock()
	if !ok {
		return fmt.Errorf("no address found for network ID %d", networkID)
	}
	msg := discovery.MessagePacket{RecipientID: networkID, Data: signal.String()}
	if peer.version == 0 {
		return l.write(&msg, peer.addr)
	}
	return l.writeReliable(msg, peer.addr)
}

// Notify registers n to receive incoming signals.
func (l *lanListener) Notify(n nethernet.Notifier) func() {
	l.notifiersMu.Lock()
	i := l.notifyCount
	l.notifyCount++
	l.notifiers[i] = n
	l.notifiersMu.Unlock()
	return sync.OnceFunc(func() {
		l.notifiersMu.Lock()
		delete(l.notifiers, i)
		l.notifiersMu.Unlock()
	})
}

// Context returns a context that is cancelled when the listener is closed.
func (l *lanListener) Context() context.Context { return l.ctx }

// Credentials returns no ICE servers: LAN connections need none.
func (l *lanListener) Credentials(context.Context) (*nethernet.Credentials, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	default:
		return nil, nil
	}
}

// NetworkID returns the network ID announced to clients.
func (l *lanListener) NetworkID() string { return strconv.FormatUint(l.networkID, 10) }

// Close stops the listener.
func (l *lanListener) Close() (err error) {
	l.once.Do(func() {
		close(l.closed)
		l.cancel(net.ErrClosed)
		err = l.conn.Close()
	})
	return err
}

func (l *lanListener) write(pk discovery.Packet, addr net.Addr) error {
	_, err := l.conn.WriteTo(discovery.Marshal(pk, l.networkID), addr)
	return err
}

// writeReliable sends msg in a reliable packet and repeats it in the background until the client
// acknowledges it.
func (l *lanListener) writeReliable(msg discovery.MessagePacket, addr net.Addr) error {
	k := reliableKey{peer: msg.RecipientID, nonce: l.nonce, sequence: l.sequence.Add(1)}
	b := discovery.Marshal(&discovery.ReliablePacket{
		RecipientID: msg.RecipientID,
		Nonce:       k.nonce,
		Sequence:    k.sequence,
		SenderID:    l.networkID,
		Message:     msg,
	}, l.networkID)
	l.pending.Store(k, nil)
	if _, err := l.conn.WriteTo(b, addr); err != nil {
		l.pending.Delete(k)
		return err
	}
	go l.resend(k, b, addr)
	return nil
}

func (l *lanListener) resend(k reliableKey, b []byte, addr net.Addr) {
	defer l.pending.Delete(k)
	for i, delay := range resendDelays {
		select {
		case <-l.closed:
			return
		case <-time.After(delay):
		}
		if _, ok := l.pending.Load(k); !ok {
			return
		}
		l.log.Debug("repeating unacknowledged reliable packet", "to", addr, "seq", k.sequence, "repeat", i+1)
		_, _ = l.conn.WriteTo(b, addr)
	}
	l.log.Warn("reliable packet never acknowledged", "to", addr, "seq", k.sequence)
}

func (l *lanListener) listen() {
	b := make([]byte, 65535)
	for {
		n, addr, err := l.conn.ReadFrom(b)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				l.log.Error("read LAN packet", "err", err)
			}
			_ = l.Close()
			return
		}
		if err := l.handlePacket(b[:n], addr); err != nil {
			l.log.Error("error handling packet", "err", err, "from", addr)
		}
	}
}

// expire forgets clients that have been silent for peerLifetime.
func (l *lanListener) expire() {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-l.closed:
			return
		case <-t.C:
		}
		l.addressesMu.Lock()
		for id, p := range l.addresses {
			if time.Since(p.t) > peerLifetime {
				delete(l.addresses, id)
			}
		}
		l.addressesMu.Unlock()
	}
}

// discoveryHeaderSize is the uint16 length prefix plus the header: packet ID, sender ID and version.
const discoveryHeaderSize = 2 + 2 + 8 + 8

func (l *lanListener) handlePacket(raw []byte, addr net.Addr) error {
	payload, err := openDiscoveryPayload(raw)
	if err != nil {
		return fmt.Errorf("decode: %w", err)
	}
	if len(payload) < discoveryHeaderSize {
		return fmt.Errorf("decode: payload too short: %d bytes", len(payload))
	}
	id := binary.LittleEndian.Uint16(payload[2:])
	senderID := binary.LittleEndian.Uint64(payload[4:])
	version := binary.LittleEndian.Uint64(payload[12:])
	if senderID == l.networkID {
		return nil
	}

	pk, _, err := discovery.Unmarshal(raw)
	if err != nil {
		l.log.Debug("undecodable discovery packet", "id", id, "from", addr, "len", len(payload), "payload", hex.EncodeToString(payload))
		return fmt.Errorf("decode: %w", err)
	}
	l.addressesMu.Lock()
	l.addresses[senderID] = lanPeer{addr: addr, version: version, t: time.Now()}
	l.addressesMu.Unlock()

	switch pk := pk.(type) {
	case *discovery.RequestPacket:
		return l.handleRequest(addr)
	case *discovery.MessagePacket:
		return l.handleMessage(pk, senderID)
	case *discovery.ReliablePacket:
		return l.handleReliable(pk, senderID, version, addr)
	case *discovery.AcknowledgementPacket:
		if pk.RecipientID == l.networkID {
			l.pending.Delete(reliableKey{peer: senderID, nonce: pk.Nonce, sequence: pk.Sequence})
			l.log.Debug("reliable packet acknowledged", "from", addr, "seq", pk.Sequence)
		}
	}
	return nil
}

func (l *lanListener) handleRequest(addr net.Addr) error {
	data := l.serverData.Load()
	if data == nil {
		return errors.New("server data not set yet")
	}
	if err := l.write(&discovery.ResponsePacket{ApplicationData: *data}, addr); err != nil {
		return fmt.Errorf("write response: %w", err)
	}
	return nil
}

// handleReliable acknowledges every reliable packet, including repeats, and handles its message the
// first time it arrives.
func (l *lanListener) handleReliable(pk *discovery.ReliablePacket, senderID, version uint64, addr net.Addr) error {
	if pk.RecipientID != l.networkID {
		return nil
	}
	if version == 0 || pk.Sequence == 0 {
		return fmt.Errorf("invalid reliable packet: version %d, sequence %d", version, pk.Sequence)
	}
	if pk.SenderID != senderID {
		return fmt.Errorf("encapsulated sender ID %d does not match %d", pk.SenderID, senderID)
	}
	if err := l.write(&discovery.AcknowledgementPacket{RecipientID: senderID, Nonce: pk.Nonce, Sequence: pk.Sequence}, addr); err != nil {
		l.log.Error("acknowledge reliable packet", "err", err, "to", addr)
	}
	if !l.receive(reliableKey{peer: senderID, nonce: pk.Nonce, sequence: pk.Sequence}) {
		l.log.Debug("acknowledged repeated reliable packet", "from", addr, "seq", pk.Sequence)
		return nil
	}
	l.log.Info("reliable signal from client, handing it to signaling", "from", addr, "seq", pk.Sequence, "signal", truncate(pk.Message.Data, 64))
	return l.handleMessage(&pk.Message, senderID)
}

// receive remembers a reliable packet and reports whether it arrived for the first time.
func (l *lanListener) receive(k reliableKey) bool {
	now := time.Now()
	l.receivedMu.Lock()
	defer l.receivedMu.Unlock()
	for other, t := range l.received {
		if now.Sub(t) > receivedLifetime {
			delete(l.received, other)
		}
	}
	if _, ok := l.received[k]; ok {
		return false
	}
	if len(l.received) >= maxReceived {
		oldest, oldestTime := k, now
		for other, t := range l.received {
			if !t.After(oldestTime) {
				oldest, oldestTime = other, t
			}
		}
		delete(l.received, oldest)
	}
	l.received[k] = now
	return true
}

// handleMessage passes the signal in pk to the registered notifiers, as discovery.Listener does.
func (l *lanListener) handleMessage(pk *discovery.MessagePacket, senderID uint64) error {
	if pk.RecipientID != l.networkID || pk.Data == "" || pk.Data == "Ping" {
		return nil
	}
	signal := &nethernet.Signal{}
	if err := signal.UnmarshalText([]byte(pk.Data)); err != nil {
		return fmt.Errorf("decode signal: %w", err)
	}
	signal.NetworkID = strconv.FormatUint(senderID, 10)

	l.notifiersMu.RLock()
	notifiers := make([]nethernet.Notifier, 0, len(l.notifiers))
	for _, n := range l.notifiers {
		notifiers = append(notifiers, n)
	}
	l.notifiersMu.RUnlock()
	for _, n := range notifiers {
		_ = n.NotifySignal(signal)
	}
	return nil
}

// discoveryKey is the key LAN discovery packets are encrypted and signed with.
var discoveryKey = sha256.Sum256(binary.LittleEndian.AppendUint64(nil, 0xdeadbeef))

// openDiscoveryPayload verifies and decrypts a LAN discovery packet: an HMAC-SHA256 checksum of the
// payload followed by the payload encrypted with AES-256-ECB and PKCS#7 padding.
func openDiscoveryPayload(b []byte) ([]byte, error) {
	if len(b) < sha256.Size+aes.BlockSize {
		return nil, fmt.Errorf("packet too short: %d bytes", len(b))
	}
	sum, ct := b[:sha256.Size], b[sha256.Size:]
	if len(ct)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("invalid ciphertext length: %d", len(ct))
	}
	block, err := aes.NewCipher(discoveryKey[:])
	if err != nil {
		return nil, err
	}
	pt := make([]byte, len(ct))
	for i := 0; i < len(ct); i += aes.BlockSize {
		block.Decrypt(pt[i:i+aes.BlockSize], ct[i:i+aes.BlockSize])
	}
	pad := int(pt[len(pt)-1])
	if pad == 0 || pad > aes.BlockSize || !bytes.Equal(pt[len(pt)-pad:], bytes.Repeat([]byte{byte(pad)}, pad)) {
		return nil, errors.New("invalid padding")
	}
	pt = pt[:len(pt)-pad]

	mac := hmac.New(sha256.New, discoveryKey[:])
	mac.Write(pt)
	if !hmac.Equal(sum, mac.Sum(nil)) {
		return nil, errors.New("checksum mismatch")
	}
	return pt, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
