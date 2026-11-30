package main

import (
	"flag"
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
	sniRefresh := flag.Bool("sni-refresh", false, "")
	path := flag.String("path", "", "")
	transport := flag.String("transport", "flv", "")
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
	probe := flag.Int("probe", 30, "")
	upServer := flag.String("up-server", "", "")
	upSniPool := flag.String("up-sni-pool", "", "")
	upProfile := flag.String("up-profile", "chat", "")
	upRate := flag.Int("up-rate", 500000, "")
	upTransport := flag.String("up-transport", "ws", "")
	strict := flag.Bool("strict", false, "")
	flag.Parse()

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

	secBytes := []byte(*secret)
	if *sni == "discover" {
		pool := cdt.DiscoveredSNI(*secret, "", *sniRefresh, true)
		*sni = cdt.PickSNI(*secret, "", pool)
		log.Printf("cdt: sni discovered(%d) -> %s", len(pool), *sni)
	} else if *sni == "" || *sni == "auto" || *sni == "random" {
		*sni = cdt.PickSNI(*secret, "", cdt.BuiltinSNI)
		log.Printf("cdt: sni derived -> %s", *sni)
	} else if *sni == "probe" {
		alive := cdt.ProbeSNI(cdt.BuiltinSNI, "", 6*time.Second, 16)
		if len(alive) > 0 {
			*sni = cdt.PickSNI(*secret, "", alive)
			log.Printf("cdt: sni probed(%d alive) -> %s", len(alive), *sni)
		} else {
			*sni = cdt.PickSNI(*secret, "", cdt.BuiltinSNI)
			log.Printf("cdt: sni probe failed, fallback -> %s", *sni)
		}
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
		probeEvery: *probe,
		upEps:      splitList(*upServer),
		upSniPool:  splitList(*upSniPool),
		upProfile:  *upProfile,
		upRate:     *upRate,
		upTrans:    *upTransport,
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
		t.up = up
		go up.probeLoop()
	}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("cdt: socks5 on %s -> %d endpoint(s)", *listen, len(cfg.eps))
	go t.probeLoop()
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
