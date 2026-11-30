package cdt

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	quic "github.com/quic-go/quic-go"
)

var BuiltinSNI = MergeSNI([]string{
	"www.qq.com", "qq.com", "www.tencent.com", "tencent.com", "mp.weixin.qq.com",
	"www.wechat.com", "game.qq.com", "www.qqmail.com", "www.weixin.qq.com", "mail.qq.com",

	"www.taobao.com", "taobao.com", "www.tmall.com", "www.alipay.com", "www.alibaba.com",
	"www.aliyun.com", "www.1688.com", "www.fliggy.com", "www.dingtalk.com", "www.youku.com",
	"www.goofish.com", "2.taobao.com", "www.aliExpress.com",

	"www.jd.com", "jd.com", "www.jdpay.com", "www.jingdong.com",

	"www.pinduoduo.com", "pinduoduo.com", "yangkeduo.com", "www.yangkeduo.com",

	"www.douyin.com", "www.toutiao.com", "www.ixigua.com", "www.feishu.cn",
	"www.bytedance.com", "www.tiktok.com", "www.capcut.com",

	"www.kuaishou.com", "kuaishou.com", "www.kuaishouzt.com",

	"weibo.com", "www.weibo.com", "m.weibo.cn", "www.sina.com.cn", "www.sina.com",

	"www.baidu.com", "baidu.com", "tieba.baidu.com", "www.iqiyi.com", "www.baidupan.com",

	"www.163.com", "www.126.com", "www.netease.com", "game.163.com", "www.lofter.com",

	"www.bilibili.com", "bilibili.com", "api.bilibili.com", "www.hdslb.com",

	"www.douyu.com", "douyu.com", "www.huya.com", "www.zhanqi.tv",

	"www.zhihu.com", "zhuanlan.zhihu.com", "www.douban.com",

	"www.meituan.com", "www.dianping.com", "www.maoyan.com", "www.xiaohongshu.com",

	"www.didiglobal.com", "www.ctrip.com", "www.qunar.com", "www.58.com",
	"www.ganji.com", "www.anjuke.com", "www.lianjia.com",

	"www.sohu.com", "www.ifeng.com", "www.mgtv.com", "www.migu.cn",
	"www.cctv.com", "www.chinadaily.com.cn",

	"www.ximalaya.com", "www.qingting.fm", "www.zhangyu.tv",
	"www.duowan.com", "www.17173.com", "www.gamersky.com",
	"www.3dmgame.com", "www.autohome.com.cn", "www.pcauto.com.cn",

	"www.jianshu.com", "www.csdn.net", "www.cnblogs.com", "www.oschina.net",
	"www.gitee.com", "www.ucloud.cn", "www.qcloud.com",
})

var BuiltinSNIWorld = []string{
	"www.google.com", "www.youtube.com", "www.cloudflare.com", "www.apple.com",
	"www.microsoft.com", "www.amazon.com", "www.wikipedia.org", "www.github.com",
	"www.netflix.com", "www.instagram.com", "www.twitter.com", "www.reddit.com",
}

func sniSeed(secret string, alpn string) []byte {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte("cdt-sni-v1|" + alpn))
	return m.Sum(nil)
}

func SNIIndex(secret, alpn string, size int) int {
	if size <= 0 {
		return 0
	}
	b := sniSeed(secret, alpn)
	n := int(b[0])<<8 | int(b[1])
	return n % size
}

func PickSNI(secret, alpn string, pool []string) string {
	if len(pool) == 0 {
		pool = BuiltinSNI
	}
	return pool[SNIIndex(secret, alpn, len(pool))]
}

func MergeSNI(groups ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, g := range groups {
		for _, d := range g {
			d = lowerTrim(d)
			if d == "" || seen[d] {
				continue
			}
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

func ProbeSNI(domains []string, alpn string, budget time.Duration, conc int) []string {
	if conc <= 0 {
		conc = 16
	}
	deadline := time.Now().Add(budget)
	var mu sync.Mutex
	alive := make([]string, 0, len(domains))
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	dial := &net.Dialer{Timeout: 4 * time.Second}
	for _, dom := range domains {
		wg.Add(1)
		go func(dom string) {
			defer wg.Done()
			if time.Now().After(deadline) {
				return
			}
			sem <- struct{}{}
			defer func() { <-sem }()
			if alpn == "h3" {
				if probeH3(dom, 4*time.Second) {
					mu.Lock()
					alive = append(alive, dom)
					mu.Unlock()
				}
				return
			}
			cfg := &tls.Config{
				ServerName:         dom,
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: true,
			}
			if alpn != "" {
				cfg.NextProtos = []string{alpn}
			}
			c, err := tls.DialWithDialer(dial, "tcp", dom+":443", cfg)
			if err != nil {
				return
			}
			st := c.ConnectionState()
			c.Close()
			if alpn != "" && st.NegotiatedProtocol != alpn {
				return
			}
			mu.Lock()
			alive = append(alive, dom)
			mu.Unlock()
		}(dom)
	}
	wg.Wait()
	sort.Strings(alive)
	return alive
}

func lowerTrim(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

func probeH3(dom string, timeout time.Duration) bool {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cfg := &tls.Config{
		ServerName:         dom,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h3"},
		InsecureSkipVerify: true,
	}
	c, err := quic.DialAddr(ctx, dom+":443", cfg, &quic.Config{HandshakeIdleTimeout: timeout})
	if err != nil {
		return false
	}
	c.CloseWithError(0, "probe")
	return true
}
