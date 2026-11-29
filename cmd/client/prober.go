package main

import (
	"time"
)

func (t *tunnel) probeLoop() {
	every := time.Duration(t.cfg.probeEvery) * time.Second
	if every <= 0 {
		every = 30 * time.Second
	}
	for {
		time.Sleep(every)
		for _, ep := range t.cfg.eps {
			go t.probeOne(ep)
		}
	}
}

func (t *tunnel) probeOne(ep string) {
	start := time.Now()
	s, err := t.dial(ep)
	if err != nil {
		t.markFail(ep)
		return
	}
	s.Close()
	t.markOK(ep, time.Since(start))
}
