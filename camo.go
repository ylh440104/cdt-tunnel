package cdt

import (
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
)

type Camo struct {
	up   *httputil.ReverseProxy
	page []byte
}

func NewCamo(upstream string) *Camo {
	c := &Camo{}
	if upstream != "" {
		if u, err := url.Parse(upstream); err == nil {
			c.up = httputil.NewSingleHostReverseProxy(u)
		}
	}
	c.page = []byte(pageHTML)
	return c
}

func (c *Camo) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Server", "nginx")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Set("Referrer-Policy", "no-referrer-when-downgrade")
	if c.up != nil {
		c.up.ServeHTTP(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		h.Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/status" {
			w.Write([]byte(`{"status":"ok","uptime":86400}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"unauthorized"}`))
		return
	}
	switch r.URL.Path {
	case "/", "/index.html":
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Cache-Control", "max-age=600")
		w.Write(c.page)
	case "/favicon.ico":
		w.WriteHeader(http.StatusNoContent)
	case "/robots.txt":
		h.Set("Content-Type", "text/plain")
		w.Write([]byte("User-agent: *\nDisallow: /api/\n"))
	default:
		h.Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("<!doctype html><html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1><hr><center>nginx</center></body></html>\n"))
	}
}

const pageHTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Index of /docs</title>
<style>body{font:14px/1.7 -apple-system,"Segoe UI",Roboto,sans-serif;color:#24292f;margin:0;background:#fff}main{max-width:820px;margin:0 auto;padding:48px 24px}h1{font-size:22px;border-bottom:1px solid #e5e7eb;padding-bottom:10px}h2{font-size:16px;margin-top:32px}ul{list-style:none;padding:0}li{padding:6px 0;border-bottom:1px dashed #eee}a{color:#0969da;text-decoration:none}a:hover{text-decoration:underline}footer{margin-top:48px;color:#8b949e;font-size:12px}</style>
</head>
<body><main>
<h1>服务状态</h1>
<p>本节点运行正常。数据同步与接口服务可用，历史同步窗口为最近 72 小时。</p>
<h2>接口</h2>
<ul>
<li><a href="/api/v1/status">/api/v1/status</a> — 服务健康状态</li>
<li><a href="/api/v1/nodes">/api/v1/nodes</a> — 节点列表（需授权）</li>
<li><a href="/api/v1/metrics">/api/v1/metrics</a> — 监控指标（需授权）</li>
</ul>
<h2>说明</h2>
<ul>
<li>日志保留 <code>7</code> 天，归档保留 <code>30</code> 天。</li>
<li>接口采用 Bearer 鉴权，未授权请求返回 401。</li>
<li>维护窗口：每周三 04:00 - 05:00（UTC+8）。</li>
</ul>
<footer>nginx</footer>
</main></body></html>
`
