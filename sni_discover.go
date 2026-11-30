package cdt

import (
	"archive/zip"
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	sniSourceUmbrella = "https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"
	sniSourceTranco   = "https://tranco-list.eu/top-1m.csv.zip"
	sniScanLines      = 200000
	sniCacheTTL       = 7 * 24 * time.Hour
)

type sniCache struct {
	Source    string    `json:"source"`
	FetchedAt time.Time `json:"fetched_at"`
	Domains   []string  `json:"domains"`
}

var multiSuffix = map[string]bool{
	"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true, "edu.cn": true,
	"co.uk": true, "org.uk": true, "co.jp": true, "com.hk": true, "com.tw": true,
	"com.au": true, "co.kr": true, "com.sg": true,
}

func registrable(host string) (string, string) {
	host = lowerTrim(host)
	if host == "" {
		return "", ""
	}
	parts := strings.Split(host, ".")
	if len(parts) < 2 {
		return host, ""
	}
	n := 2
	if len(parts) >= 3 {
		last2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
		if multiSuffix[last2] {
			n = 3
		}
	}
	if len(parts) < n {
		return host, ""
	}
	base := strings.Join(parts[len(parts)-n:], ".")
	return base, host
}

func parseRankCSV(r *bufio.Scanner, out map[string]*sniCandidate) {
	for r.Scan() {
		line := r.Text()
		i := strings.IndexByte(line, ',')
		if i <= 0 || i+1 >= len(line) {
			continue
		}
		var rank int
		for _, ch := range line[:i] {
			if ch < '0' || ch > '9' {
				rank = 0
				break
			}
			rank = rank*10 + int(ch-'0')
		}
		if rank == 0 {
			continue
		}
		host := lowerTrim(line[i+1:])
		base, _ := registrable(host)
		if base == "" {
			continue
		}
		c, ok := out[base]
		if !ok {
			c = &sniCandidate{base: base, best: rank}
			out[base] = c
		}
		if rank < c.best {
			c.best = rank
		}
		c.count++
		if strings.HasPrefix(host, "www.") && c.www == "" {
			c.www = host
		}
		if len(c.hosts) < 4 {
			c.hosts = append(c.hosts, host)
		}
	}
}

func downloadZipCSV(ctx context.Context, url string, maxLines int) ([][2]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, errors.New("status " + resp.Status)
	}
	tmp, err := os.CreateTemp("", "sni-rank-*.zip")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.ReadFrom(resp.Body); err != nil {
		tmp.Close()
		return nil, err
	}
	tmp.Close()
	zr, err := zip.OpenReader(tmp.Name())
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	if len(zr.File) == 0 {
		return nil, errors.New("empty archive")
	}
	rc, err := zr.File[0].Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	rows := make([][2]string, 0, maxLines)
	sc := bufio.NewScanner(rc)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if len(rows) >= maxLines {
			break
		}
		line := sc.Text()
		i := strings.IndexByte(line, ',')
		if i <= 0 || i+1 >= len(line) {
			continue
		}
		rows = append(rows, [2]string{line[:i], lowerTrim(line[i+1:])})
	}
	return rows, sc.Err()
}

func DownloadTranco(ctx context.Context) (map[string]int, error) {
	rows, err := downloadZipCSV(ctx, sniSourceTranco, sniScanLines)
	if err != nil {
		return nil, err
	}
	out := make(map[string]int, len(rows))
	for _, r := range rows {
		rank := 0
		ok := true
		for _, ch := range r[0] {
			if ch < '0' || ch > '9' {
				ok = false
				break
			}
			rank = rank*10 + int(ch-'0')
		}
		if !ok || rank == 0 {
			continue
		}
		if _, seen := out[r[1]]; !seen {
			out[r[1]] = rank
		}
	}
	return out, nil
}

type sniCandidate struct {
	base  string
	best  int
	count int
	www   string
	hosts []string
}

func DownloadRank(ctx context.Context) (map[string]*sniCandidate, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sniSourceUmbrella, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, errors.New("rank source status " + resp.Status)
	}
	tmp, err := os.CreateTemp("", "sni-rank-*.zip")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.ReadFrom(resp.Body); err != nil {
		tmp.Close()
		return nil, err
	}
	tmp.Close()

	zr, err := zip.OpenReader(tmp.Name())
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	if len(zr.File) == 0 {
		return nil, errors.New("empty rank archive")
	}
	rc, err := zr.File[0].Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	out := map[string]*sniCandidate{}
	sc := bufio.NewScanner(rc)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	n := 0
	for sc.Scan() {
		n++
		if n > sniScanLines {
			break
		}
		line := sc.Text()
		i := strings.IndexByte(line, ',')
		if i <= 0 || i+1 >= len(line) {
			continue
		}
		rank := 0
		okNum := true
		for _, ch := range line[:i] {
			if ch < '0' || ch > '9' {
				okNum = false
				break
			}
			rank = rank*10 + int(ch-'0')
		}
		if !okNum || rank == 0 {
			continue
		}
		host := lowerTrim(line[i+1:])
		base, _ := registrable(host)
		if base == "" {
			continue
		}
		c, ok := out[base]
		if !ok {
			c = &sniCandidate{base: base, best: rank}
			out[base] = c
		}
		if rank < c.best {
			c.best = rank
		}
		c.count++
		if strings.HasPrefix(host, "www.") && c.www == "" {
			c.www = host
		}
		if len(c.hosts) < 4 {
			c.hosts = append(c.hosts, host)
		}
	}
	return out, sc.Err()
}

type ScoredSNI struct {
	Domain string `json:"domain"`
	Base   string `json:"base"`
	Rank   int    `json:"rank"`
	Count  int    `json:"count"`
}

func RankCandidates(cands map[string]*sniCandidate, limit int) []ScoredSNI {
	var out []ScoredSNI
	for _, c := range cands {
		if c.best > 5000 && c.count < 3 {
			continue
		}
		host := c.www
		if host == "" {
			host = "www." + c.base
		}
		out = append(out, ScoredSNI{Domain: host, Base: c.base, Rank: c.best, Count: c.count})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Rank < out[j].Rank })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func sniCachePath() string {
	dir, err := os.UserCacheDir()
	if err != nil || dir == "" {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "cdt-sni-pool.json")
}

func LoadSNICache() ([]string, time.Time, bool) {
	b, err := os.ReadFile(sniCachePath())
	if err != nil {
		return nil, time.Time{}, false
	}
	var c sniCache
	if err := json.Unmarshal(b, &c); err != nil || len(c.Domains) == 0 {
		return nil, time.Time{}, false
	}
	return c.Domains, c.FetchedAt, true
}

func SaveSNICache(domains []string) error {
	c := sniCache{Source: sniSourceUmbrella, FetchedAt: time.Now(), Domains: domains}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return os.WriteFile(sniCachePath(), b, 0o600)
}

func DiscoverSNI(ctx context.Context, probe bool, alpn string, conc int, budget time.Duration) ([]string, error) {
	cands, err := DownloadRank(ctx)
	if err != nil {
		return nil, err
	}
	tranco, terr := DownloadTranco(ctx)
	scored := RankCandidates(cands, 0)
	if terr == nil && len(tranco) > 0 {
		trusted := make([]ScoredSNI, 0, len(scored))
		for _, s := range scored {
			r, ok := tranco[s.Base]
			if !ok || r > 50000 {
				continue
			}
			if s.Count < 2 {
				continue
			}
			s.Rank = r
			trusted = append(trusted, s)
		}
		sort.Slice(trusted, func(i, j int) bool { return trusted[i].Rank < trusted[j].Rank })
		scored = trusted
	}
	if len(scored) > 120 {
		scored = scored[:120]
	}
	domains := make([]string, 0, len(scored))
	for _, s := range scored {
		domains = append(domains, s.Domain)
	}
	if probe && len(domains) > 0 {
		alive := ProbeSNI(domains, alpn, budget, conc)
		if len(alive) > 0 {
			domains = alive
		}
	}
	if len(domains) == 0 {
		return nil, errors.New("no sni discovered")
	}
	_ = SaveSNICache(domains)
	return domains, nil
}

func DiscoveredSNI(secret, alpn string, refresh bool, probe bool) []string {
	if !refresh {
		if d, at, ok := LoadSNICache(); ok && time.Since(at) < sniCacheTTL {
			return d
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	d, err := DiscoverSNI(ctx, probe, alpn, 8, 20*time.Second)
	if err != nil || len(d) == 0 {
		if cached, _, ok := LoadSNICache(); ok {
			return cached
		}
		return BuiltinSNI
	}
	return d
}
