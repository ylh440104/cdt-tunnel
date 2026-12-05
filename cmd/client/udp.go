package main

import (
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync"

	"cdt/core"
)

type udpRelay struct {
	t       *tunnel
	uc      *net.UDPConn
	mu      sync.Mutex
	streams map[string]*cdt.Stream
	client  *net.UDPAddr
}

func buildUDPHeader(addr string) []byte {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil
	}
	out := []byte{0, 0, 0, 0}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out[3] = 1
			out = append(out, v4...)
		} else {
			out[3] = 4
			out = append(out, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil
		}
		out[3] = 3
		out = append(out, byte(len(host)))
		out = append(out, host...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	return append(out, pb[:]...)
}

func parseUDPHeader(b []byte) (string, []byte, bool) {
	if len(b) < 4 || b[2] != 0 {
		return "", nil, false
	}
	atyp := b[3]
	p := b[4:]
	var host string
	switch atyp {
	case 1:
		if len(p) < 4 {
			return "", nil, false
		}
		host = net.IP(p[:4]).String()
		p = p[4:]
	case 4:
		if len(p) < 16 {
			return "", nil, false
		}
		host = net.IP(p[:16]).String()
		p = p[16:]
	case 3:
		if len(p) < 1 || len(p) < 1+int(p[0]) {
			return "", nil, false
		}
		host = string(p[1 : 1+p[0]])
		p = p[1+int(p[0]):]
	default:
		return "", nil, false
	}
	if len(p) < 2 {
		return "", nil, false
	}
	port := binary.BigEndian.Uint16(p[:2])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), p[2:], true
}

func handleUDPAssociate(c net.Conn, t *tunnel) {
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer uc.Close()
	la := uc.LocalAddr().(*net.UDPAddr)
	rep := []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(rep[8:], uint16(la.Port))
	if _, err := c.Write(rep); err != nil {
		return
	}
	r := &udpRelay{t: t, uc: uc, streams: make(map[string]*cdt.Stream)}
	go r.readFromClient()
	io.Copy(io.Discard, c)
	r.close()
}

func (r *udpRelay) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, st := range r.streams {
		st.Close()
		delete(r.streams, k)
	}
}

func (r *udpRelay) clientAddr() *net.UDPAddr {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.client
}

func (r *udpRelay) readFromClient() {
	buf := make([]byte, 65535)
	for {
		n, from, err := r.uc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		addr, payload, ok := parseUDPHeader(buf[:n])
		if !ok {
			continue
		}
		r.mu.Lock()
		if r.client == nil {
			r.client = from
		}
		st := r.streams[addr]
		if st == nil {
			s, err := r.t.get()
			if err == nil {
				st, err = s.OpenStream([]byte("udp://" + addr))
			}
			if err == nil {
				r.streams[addr] = st
				go r.pump(addr, st)
			} else {
				st = nil
			}
		}
		r.mu.Unlock()
		if st == nil {
			continue
		}
		if err := st.WritePacket(payload); err != nil {
			r.mu.Lock()
			delete(r.streams, addr)
			r.mu.Unlock()
		}
	}
}

func (r *udpRelay) pump(addr string, st *cdt.Stream) {
	for {
		p, err := st.ReadPacket()
		if err != nil {
			r.mu.Lock()
			delete(r.streams, addr)
			r.mu.Unlock()
			return
		}
		to := r.clientAddr()
		if to == nil {
			return
		}
		hdr := buildUDPHeader(addr)
		if hdr == nil {
			return
		}
		out := make([]byte, 0, len(hdr)+len(p))
		out = append(out, hdr...)
		out = append(out, p...)
		if _, err := r.uc.WriteToUDP(out, to); err != nil {
			return
		}
	}
}
