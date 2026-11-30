package cdt

import (
	"io"
	"os"
	"testing"
	"time"
)

func TestQUICThroughput(t *testing.T) {
	if os.Getenv("CDT_BENCH") == "" {
		t.Skip("set CDT_BENCH=1 to run")
	}
	crt := testCert(t)
	l, err := ListenQUIC("127.0.0.1:0", crt, "h3-bench")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	const total = 8 << 20
	srvErr := make(chan error, 1)
	go func() {
		c, err := AcceptQUIC(l)
		if err != nil {
			srvErr <- err
			return
		}
		buf := make([]byte, 1417)
		for i := 0; i < total/len(buf); i++ {
			if _, err := c.Write(buf); err != nil {
				srvErr <- err
				return
			}
		}
		srvErr <- nil
	}()

	c, err := DialQUIC(l.Addr().String(), "bench", "h3-bench", nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	n, err := io.CopyN(io.Discard, c, total)
	if err != nil {
		t.Fatalf("copy: %v", err)
	}
	d := time.Since(start)
	mbps := float64(n) / (1 << 20) / d.Seconds()
	t.Logf("QUIC loopback: %d bytes in %v = %.2f MB/s", n, d, mbps)
	if err := <-srvErr; err != nil {
		t.Fatalf("server: %v", err)
	}
}
