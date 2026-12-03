package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	sshMsgKexInit    = 20
	maxSshPacketSize = 65536
)

var (
	pqSshKexCandidates = []string{
		"mlkem768x25519-sha256",
		"mlkem1024nistp384-sha384",
		"mlkem768nistp256-sha256",
		"sntrup761x25519-sha512",
		"sntrup761x25519-sha512@openssh.com",
	}
	pqSshHostKeyPrefixes = []string{
		"ssh-mldsa44-ed25519",
		"ssh-mldsa65-ed25519",
		"ssh-mldsa87-ed25519",
		"mldsa",
	}
)

// ParseSshKexInitPayload parses an RFC 4253 SSH_MSG_KEXINIT payload (starting with byte 20)
// and extracts kex_algorithms and server_host_key_algorithms.
func ParseSshKexInitPayload(payload []byte) (kex []string, hostKeys []string, err error) {
	// 1 byte msg type + 16 bytes cookie
	if len(payload) < 17 {
		return nil, nil, errors.New("KEXINIT payload too short")
	}
	if payload[0] != sshMsgKexInit {
		return nil, nil, fmt.Errorf("unexpected SSH message type %d (want 20)", payload[0])
	}
	offset := 17

	readNameList := func() ([]string, error) {
		if offset+4 > len(payload) {
			return nil, errors.New("truncated name-list length in KEXINIT")
		}
		n := int(binary.BigEndian.Uint32(payload[offset : offset+4]))
		offset += 4
		if n < 0 || offset+n > len(payload) {
			return nil, errors.New("truncated name-list body in KEXINIT")
		}
		raw := string(payload[offset : offset+n])
		offset += n
		if raw == "" {
			return []string{}, nil
		}
		parts := strings.Split(raw, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				out = append(out, p)
			}
		}
		return out, nil
	}

	kex, err = readNameList()
	if err != nil {
		return nil, nil, fmt.Errorf("kex_algorithms: %w", err)
	}
	hostKeys, err = readNameList()
	if err != nil {
		return nil, nil, fmt.Errorf("server_host_key_algorithms: %w", err)
	}
	return kex, hostKeys, nil
}

// ClassifySshAlgorithms detects hybrid PQ KEX, hybrid PQ host keys, and bare Ed25519 exposure.
func ClassifySshAlgorithms(kex, hostKeys []string) (pqKex *string, pqHostKey *string, ed25519Flag bool) {
	kexSet := make(map[string]bool, len(kex))
	for _, k := range kex {
		kexSet[strings.ToLower(k)] = true
	}
	for _, cand := range pqSshKexCandidates {
		if kexSet[cand] {
			val := cand
			pqKex = &val
			break
		}
	}
	if pqKex == nil {
		for _, k := range kex {
			kl := strings.ToLower(k)
			if strings.Contains(kl, "mlkem") || strings.Contains(kl, "sntrup761") {
				val := k
				pqKex = &val
				break
			}
		}
	}

	hasBareEd25519 := false
	for _, hk := range hostKeys {
		hkl := strings.ToLower(hk)
		if hkl == "ssh-ed25519" || strings.HasPrefix(hkl, "ssh-ed25519-cert") {
			hasBareEd25519 = true
		}
		if pqHostKey == nil {
			for _, pref := range pqSshHostKeyPrefixes {
				if strings.HasPrefix(hkl, pref) {
					val := hk
					pqHostKey = &val
					break
				}
			}
		}
	}

	ed25519Flag = hasBareEd25519 && pqHostKey == nil
	return pqKex, pqHostKey, ed25519Flag
}

// ProbeSsh connects to ip:22, performs SSH banner exchange, and parses the server's
// SSH_MSG_KEXINIT packet cleanly without attempting authentication.
func ProbeSsh(ctx context.Context, ip netip.Addr) SshProbeResult {
	start := time.Now()
	res := SshProbeResult{
		Probed:            true,
		KexAlgorithms:     []string{},
		HostKeyAlgorithms: []string{},
	}

	dialCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(dialCtx, "tcp", net.JoinHostPort(ip.String(), "22"))
	if err != nil {
		res.Error = fmt.Sprintf("port 22 unreachable: %v", err)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	defer conn.Close()

	deadline, ok := dialCtx.Deadline()
	if !ok {
		deadline = time.Now().Add(3500 * time.Millisecond)
	}
	_ = conn.SetDeadline(deadline)

	reader := bufio.NewReader(conn)
	// Read server identification string (RFC 4253 §4.2 allows up to a few preamble lines)
	var banner string
	for i := 0; i < 8; i++ {
		line, err := reader.ReadString('\n')
		if err != nil {
			res.Error = fmt.Sprintf("failed reading SSH banner: %v", err)
			res.LatencyMs = time.Since(start).Milliseconds()
			return res
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "SSH-") {
			banner = line
			break
		}
	}
	if banner == "" {
		res.Error = "no SSH-2.0 banner received on port 22"
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	res.Banner = banner

	// Send client identification string so server emits SSH_MSG_KEXINIT
	if _, err := conn.Write([]byte("SSH-2.0-PQCheck_1.0\r\n")); err != nil {
		res.Error = fmt.Sprintf("failed writing client SSH banner: %v", err)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	// Read binary packet header: 4-byte packet_length + 1-byte padding_length
	header := make([]byte, 5)
	if _, err := io.ReadFull(reader, header); err != nil {
		res.Error = fmt.Sprintf("failed reading SSH KEXINIT header: %v", err)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	packetLen := int(binary.BigEndian.Uint32(header[0:4]))
	paddingLen := int(header[4])
	if packetLen < 2 || packetLen > maxSshPacketSize {
		res.Error = fmt.Sprintf("invalid SSH packet length %d", packetLen)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	payloadLen := packetLen - paddingLen - 1
	if payloadLen < 17 {
		res.Error = fmt.Sprintf("SSH KEXINIT payload too small (%d bytes)", payloadLen)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	body := make([]byte, packetLen-1)
	if _, err := io.ReadFull(reader, body); err != nil {
		res.Error = fmt.Sprintf("failed reading SSH KEXINIT body: %v", err)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	kex, hostKeys, err := ParseSshKexInitPayload(body[:payloadLen])
	if err != nil {
		res.Error = fmt.Sprintf("KEXINIT parse error: %v", err)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}

	pqKex, pqHostKey, ed25519Flag := ClassifySshAlgorithms(kex, hostKeys)
	res.Reachable = true
	res.KexAlgorithms = kex
	res.HostKeyAlgorithms = hostKeys
	res.HybridPqKex = pqKex
	res.HybridPqHostKey = pqHostKey
	res.Ed25519HostKeyFlag = ed25519Flag
	res.LatencyMs = time.Since(start).Milliseconds()
	return res
}
