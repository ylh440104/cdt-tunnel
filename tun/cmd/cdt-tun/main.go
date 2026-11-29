package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"cdtun/tun2socks"
)

func main() {
	name := flag.String("tun", "tun0", "")
	gateway := flag.String("gateway", "10.7.0.1", "")
	mtu := flag.Int("mtu", 1500, "")
	socks := flag.String("socks", "127.0.0.1:1080", "")
	setup := flag.Bool("setup", false, "")
	flag.Parse()

	d := &tun2socks.SocksDialer{Addr: *socks}
	st, err := tun2socks.New(tun2socks.Options{
		MTU:     *mtu,
		Gateway: *gateway,
		Dialer:  d,
	})
	if err != nil {
		log.Fatal(err)
	}
	f, err := tun2socks.OpenTUN(*name)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()

	if *setup {
		if err := tun2socks.Setup(*name, *gateway, *mtu); err != nil {
			log.Printf("cdt-tun: setup warning: %v", err)
		}
	}

	tun2socks.Pump(f, st.Endpoint(), st.MTU())
	log.Printf("cdt-tun: %s up, gateway=%s, socks=%s", *name, *gateway, *socks)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	if *setup {
		tun2socks.Teardown(*name)
	}
}
