package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"cdt"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:1080", "")
	server := flag.String("server", "", "")
	sni := flag.String("sni", "", "")
	sniPool := flag.String("sni-pool", "", "")
	sniRefresh := flag.Bool("sni-refresh", false, "refresh validated online candidates")
	sniSource := flag.String("sni-source", cdt.DefaultSNISource, "primary HTTPS rank archive")
	sniCheckSource := flag.String("sni-check-source", cdt.DefaultSNICheckSource, "secondary HTTPS rank archive")
	sniALPN := flag.String("sni-probe-alpn", "auto", "auto, h2, h3, http/1.1 or tls")
	sniCache := flag.String("sni-cache-dir", "", "validated candidate cache directory")
	sniHost := flag.String("sni-host", "", "server IP for host-matched SNI discovery")
	sniSeed := flag.String("sni-seed", "", "extra fixed candidate domains, comma separated")
	sniSeedOff := flag.Bool("sni-seed-off", false, "do not use the built-in big-site seed list")
	sniNoOnline := flag.Bool("sni-no-online", false, "skip rank downloads and verify the seed list only")
	sniLimit := flag.Int("sni-limit", 60, "maximum online candidates")
	sniTimeout := flag.Duration("sni-timeout", 75*time.Second, "total online discovery timeout")
	secretOldFile := flag.String("secret-old-file", "", "comma separated old secrets still accepted during rotation")
	rotatePeriod := flag.Duration("rotate-period", 0, "derive a new key every period from the master secret (0 disables)")
	rotateWindow := flag.Int("rotate-window", 1, "neighbouring rotation rounds also accepted, to absorb clock skew")
	genSecret := flag.Bool("gen-secret", false, "print a fresh random secret and exit")
	echConfig := flag.String("ech-config", "", "base64 ECHConfigList from the server; hides the real SNI")
	diagMode := flag.Bool("diagnose", false, "probe local, domestic, outside and server reachability, then classify")
	diagJSON := flag.Bool("diagnose-json", false, "print the diagnosis as JSON")
	sniList := flag.Bool("sni-list", false, "discover and print validated candidates without starting a tunnel")
	path := flag.String("path", "", "")
	transport := flag.String("transport", "auto", "")
	quicServer := flag.String("quic-server", "", "QUIC endpoint used by auto mode, e.g. host:8446")
	brutalRate := flag.Float64("brutal-rate", 0, "QUIC send rate in Mbps for the Brutal controller (0 keeps the default)")
	sctpServer := flag.String("sctp-server", "", "SCTP endpoint used by -transport sctp, e.g. host:8448")
	sctpEncap := flag.Int("sctp-udp-encap", 0, "send SCTP inside UDP on this port (RFC 6951), 0 sends raw protocol 132")
	multipath := flag.Int("multipath", 1, "bond this many carriers into one session")
	flvPath := flag.String("flv-path", "", "")
	secret := flag.String("secret", "", "")
	secretFile := flag.String("secret-file", "", "")
	pin := flag.String("pin", "", "")
	tofu := flag.String("tofu", "", "")
	cdn := flag.Bool("cdn", false, "")
	socksUser := flag.String("socks-user", "", "")
	socksPass := flag.String("socks-pass", "", "")
	conns := flag.Int("conns", 4, "")
	padMin := flag.Int("pad-min", 0, "")
	padMax := flag.Int("pad-max", 0, "")
	jitter := flag.Int("jitter", 0, "")
	profile := flag.String("profile", "video", "")
	rate := flag.Int("rate", 0, "")
	budget := flag.Int("budget", 0, "")
	maxAge := flag.Int("max-age", 0, "")
	dialJitter := flag.Int("dial-jitter", 150, "")
	dialTO := flag.Duration("dial-timeout", 5*time.Second, "per-endpoint connect timeout")
	probe := flag.Int("probe", 30, "")
	upServer := flag.String("up-server", "", "")
	upSniPool := flag.String("up-sni-pool", "", "")
	upProfile := flag.String("up-profile", "chat", "")
	upRate := flag.Int("up-rate", 500000, "")
	upTransport := flag.String("up-transport", "ws", "")
	rateMod := flag.Bool("rate-modulate", true, "vary the shaping rate over time instead of a flat line")
	sniSplit := flag.Int("sni-split", 120, "split the TLS ClientHello at this offset (0 disables)")
	sniDisord := flag.Bool("sni-split-disorder", false, "send the ClientHello tail before the head")
	sniDelay := flag.Duration("sni-split-delay", 0, "delay between ClientHello fragments")
	portHop := flag.String("port-hop", "", "random destination port per connection, e.g. 20000-30000")
	family := flag.String("family", "auto", "auto, 4 or 6")
	noReuse := flag.Bool("no-reuse", false, "open a fresh tunnel session per proxied connection")
	strict := flag.Bool("strict", false, "")
	flag.Parse()
	if *brutalRate > 0 {
		// Brutal sizes its window from rate x RTT, so a rate far above the real
		// link floods the bottleneck and the surplus is dropped and resent.
		os.Setenv("CDT_BRUTAL_RATE", fmt.Sprintf("%d", int64(*brutalRate*1000*1000)))
		log.Printf("cdt: brutal rate %.1f Mbps", *brutalRate)
	}

	if *genSecret {
		s, err := cdt.GenerateSecret()
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(s)
		return
	}

	probeALPN := *sniALPN
	if probeALPN == "auto" {
		probeALPN = "http/1.1"
		if *transport == "h2" {
			probeALPN = "h2"
		} else if *transport == "quic" {
			probeALPN = "h3"
		}
	} else if probeALPN == "tls" {
		probeALPN = ""
	}
	discover := func() (*cdt.SNIDiscoveryResult, error) {
		ctx, cancel := context.WithTimeout(context.Background(), *sniTimeout)
		defer cancel()
		hostIP := *sniHost
		for _, ep := range splitList(*server) {
			if hostIP != "" {
				break
			}
			if h, _, err := net.SplitHostPort(ep); err == nil {
				if net.ParseIP(h) != nil {
					hostIP = h
					break
				}
				if addrs, lerr := net.LookupIP(h); lerr == nil && len(addrs) > 0 {
					hostIP = addrs[0].String()
					break
				}
			}
		}
		seed := cdt.BuiltinSNISeed
		if *sniSeedOff {
			seed = nil
		}
		seed = cdt.MergeSNI(seed, splitList(*sniSeed))
		return cdt.DiscoverSNIPool(ctx, cdt.SNIDiscoveryOptions{
			Source: *sniSource, CheckSource: *sniCheckSource, ALPN: probeALPN,
			Limit: *sniLimit, CacheDir: *sniCache, Refresh: *sniRefresh,
			Seed: seed, SkipOnline: *sniNoOnline, HostIP: hostIP,
		})
	}
	if *diagMode {
		runDiagnose(*server, *sni, *diagJSON)
		return
	}
	if *sniList {
		result, err := discover()
		if err != nil {
			log.Fatal("cdt: SNI discovery: ", err)
		}
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(result); err != nil {
			log.Fatal(err)
		}
		return
	}

	if *secretFile != "" {
		if b, err := os.ReadFile(*secretFile); err == nil {
			*secret = strings.TrimSpace(string(b))
		}
	}
	if *pin == "" && *tofu == "" && !*cdn {
		log.Println("cdt: refusing to start without -pin or -tofu (mitm protection)")
		return
	}
	if *secret == "" || *server == "" {
		log.Println("cdt: -server and -secret are required")
		return
	}

	secKeys := [][]byte{[]byte(*secret)}
	for _, f := range strings.Split(*secretOldFile, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		b, rerr := os.ReadFile(f)
		if rerr != nil {
			log.Fatalf("cdt: old secret: %v", rerr)
		}
		if k := strings.TrimSpace(string(b)); k != "" {
			secKeys = append(secKeys, []byte(k))
		}
	}
	var secSet *cdt.SecretSet
	var serr error
	if *rotatePeriod > 0 {
		secSet, serr = cdt.RotatingSecrets([]byte(*secret), *rotatePeriod, *rotateWindow)
		if serr == nil {
			log.Printf("cdt: automatic key rotation every %s (round %d)", *rotatePeriod, secSet.Round())
		}
	} else {
		secSet, serr = cdt.NewSecretSet(secKeys...)
	}
	if serr != nil {
		log.Fatalf("cdt: %v", serr)
	}
	secBytes := []byte(*secret)
	switch *sni {
	case "discover", "auto", "probe", "random":
		result, err := discover()
		if err != nil {
			log.Fatal("cdt: SNI discovery: ", err)
		}
		if *sni == "random" {
			*sni, err = cdt.RandomSNI(result.Domains)
			if err != nil {
				log.Fatal(err)
			}
		} else {
			*sni = cdt.PickSNI(*secret, probeALPN, result.Domains)
		}
		log.Printf("cdt: SNI candidates=%d local=%d seed=%d online=%t verified=%d cached=%t selected=%s", result.Candidates, result.LocalUsed, result.SeedUsed, result.OnlineUsed, len(result.Domains), result.FromCache, *sni)
		if result.LocalUsed == 0 {
			log.Println("cdt: no hostname resolves to this server; SNI and destination IP will not match")
			log.Println("cdt: point a domain at this server and use its certificate to remove that mismatch")
		}
		log.Println("cdt: candidate validation does not verify this server's certificate or SNI allowlist")
	}
	if *path == "" {
		*path = cdt.DeriveWSPath(secBytes)
	}
	if *flvPath == "" {
		*flvPath = cdt.DeriveFLVPath(secBytes)
	}
	cfg := config{
		eps:        splitList(*server),
		sni:        *sni,
		sniPool:    splitList(*sniPool),
		path:       *path,
		transport:  *transport,
		quicServer: *quicServer,
		sctpServer: *sctpServer,
		sctpEncap:  *sctpEncap,
		multipath:  *multipath,
		flvPath:    *flvPath,
		secret:     *secret,
		pin:        *pin,
		tofu:       *tofu,
		cdn:        *cdn,
		socksUser:  *socksUser,
		socksPass:  *socksPass,
		conns:      *conns,
		padMin:     *padMin,
		padMax:     *padMax,
		jitter:     *jitter,
		profile:    *profile,
		rate:       *rate,
		budget:     int64(*budget),
		maxAge:     *maxAge,
		dialJitter: *dialJitter,
		dialTO:     *dialTO,
		probeEvery: *probe,
		upEps:      splitList(*upServer),
		upSniPool:  splitList(*upSniPool),
		upProfile:  *upProfile,
		upRate:     *upRate,
		noReuse:    *noReuse,
		sniSplit:   *sniSplit,
		sniDisord:  *sniDisord,
		sniDelay:   *sniDelay,
		family:     *family,
		echConfig:  *echConfig,
		secretSet:  secSet,
		rateMod:    *rateMod,
		upTrans:    *upTransport,
	}

	if *portHop != "" {
		lo, hi, ok := parsePortRange(*portHop)
		if !ok {
			log.Fatalf("cdt: invalid -port-hop %q (want e.g. 20000-30000)", *portHop)
		}
		cfg.hopFrom, cfg.hopTo = lo, hi
	}
	switch cfg.family {
	case "auto", "4", "6":
	default:
		log.Fatalf("cdt: invalid -family %q (want auto, 4 or 6)", cfg.family)
	}
	if reportWarnings(validate(cfg), *strict) {
		return
	}
	t := newTunnel(cfg)
	if len(cfg.upEps) > 0 {
		uc := cfg
		uc.eps = cfg.upEps
		uc.profile = cfg.upProfile
		uc.rate = cfg.upRate
		uc.transport = cfg.upTrans
		uc.budget = 0
		if len(cfg.upSniPool) > 0 {
			uc.sniPool = cfg.upSniPool
		}
		up := newTunnel(uc)
		up.tlsCache = t.tlsCache
		t.up = up
		go up.probeLoop()
	}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("cdt: socks5 on %s -> %d endpoint(s)", *listen, len(cfg.eps))
	if !cfg.noReuse {
		go t.probeLoop()
	}
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			handleSocks(c, t)
		}(c)
	}
}

func runDiagnose(server, sni string, asJSON bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	report := cdt.Diagnose(ctx, server, sni)
	if asJSON {
		out, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(string(out))
		return
	}
	for _, p := range report.Probes {
		status := "ok"
		if !p.OK() {
			status = string(p.Kind)
		}
		fmt.Printf("%-12s %-28s %-9s %6.0fms", p.Name, p.Target, status, float64(p.Latency.Microseconds())/1000)
		if p.Detail != "" {
			fmt.Printf("  %s", p.Detail)
		}
		fmt.Println()
	}
	fmt.Printf("\nverdict: %s\n", report.Verdict)
	for _, a := range report.Advice {
		fmt.Printf("  - %s\n", a)
	}
}
