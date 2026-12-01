package cdt

// BuiltinSNISeed is a small fixed set of large-site hostnames.
// These are only candidates: every entry still has to pass DNS, certificate
// and ALPN validation before it can be selected. Links in comments are shown
// by registrable domain only, so this file stays a plain hostname list.
var BuiltinSNISeed = MergeSNI([]string{
	"www.qq.com", "www.tencent.com", "mp.weixin.qq.com", "game.qq.com",
	"www.taobao.com", "www.tmall.com", "www.alipay.com", "www.aliyun.com",
	"www.1688.com", "www.fliggy.com", "www.dingtalk.com",
	"www.jd.com", "www.jdpay.com", "www.pinduoduo.com",
	"www.douyin.com", "www.toutiao.com", "www.ixigua.com", "www.feishu.cn",
	"www.kuaishou.com", "weibo.com", "www.sina.com.cn",
	"www.baidu.com", "tieba.baidu.com", "www.iqiyi.com",
	"www.163.com", "www.126.com", "www.bilibili.com",
	"www.douyu.com", "www.huya.com", "www.zhihu.com", "www.douban.com",
	"www.meituan.com", "www.dianping.com", "www.xiaohongshu.com",
	"www.ctrip.com", "www.qunar.com", "www.58.com", "www.lianjia.com",
	"www.sohu.com", "www.ifeng.com", "www.mgtv.com", "www.cctv.com",
	"www.ximalaya.com", "www.csdn.net", "www.oschina.net", "www.gitee.com",
	"www.autohome.com.cn", "www.17173.com", "www.gamersky.com",
})
