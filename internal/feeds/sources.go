// Package feeds 抓取公开风险 IP 数据源，维护可并发查询的风险前缀表。
package feeds

// Format 数据源的响应格式
type Format int

const (
	// FormatText 每行一个 IP/CIDR，支持 # 和 ; 注释（含行内注释）与 Tor exit-addresses 格式
	FormatText Format = iota
	// FormatRSS Project Honey Pot RSS，IP 位于 <item><title>
	FormatRSS
	// FormatHostPort 每行一个代理地址："ip:port"、"scheme://ip:port" 或 "[v6]:port"，去掉协议与端口
	FormatHostPort
)

// Tag 数据源附带的属性标记，可组合；与是否进入风险表相互独立
type Tag uint8

const (
	// TagProxy 代理 / VPN / Tor / 中继出口
	TagProxy Tag = 1 << iota
	// TagIDC 数据中心 / 云主机
	TagIDC
)

// Feed 单个风险数据源；ID 作为命中原因返回给调用方
type Feed struct {
	ID     string
	URL    string
	Format Format
	Tags   Tag
	// TagOnly 只贡献 Tags，不进入风险表（误报高或本身不代表恶意，如公开代理列表）
	TagOnly bool
	// Trusted 可信来源（官方公布的爬虫/监控/支付回调网段）：只进入可信表，命中的 IP 不判定为风险，
	// ID 作为 isTrustedBot 返回。入表前经 checkTrusted 校验，Tags/TagOnly 不生效
	Trusted bool
	// NarrowOnly 只采信窄前缀：丢弃宽于 v4 /20、v6 /48 的条目（单方维护、含大段的源，
	// 避免其新增的大网段未经其他源印证就直接生效）
	NarrowOnly bool
}

// trustedListBase 可信网段镜像：sefinek/trusted-ips-whitelist 每 6 小时从各厂商官方地址同步并归一化为纯文本
const trustedListBase = "https://raw.githubusercontent.com/sefinek/trusted-ips-whitelist/main/lists/"

func trusted(id string) Feed {
	return Feed{ID: id, URL: trustedListBase + id + "/ips.txt", Trusted: true}
}

// DefaultFeeds 默认数据源。合并时按此顺序进行，同一前缀出现在多个源时后者的 ID 生效。
//
// 未收录（与现有数据重复）：dshield 已 100% 被 firehol-level1 等覆盖；云厂商官方段已在 data/idc；
// iCloud Private Relay 已由 data/idc/apple.txt 覆盖（netlists.ProxyProviders 标记为代理）。
var DefaultFeeds = []Feed{
	// 机房 IP 访问即视为风险（本质与 VPN 相同）；同时作为 isIdc 的备份来源，补充 data/idc 未覆盖的厂商
	{ID: "X4BNet-datacenter", URL: "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt", Tags: TagIDC},
	{ID: "X4BNet-vpn", URL: "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt", Tags: TagProxy},
	{ID: "torproject-exit", URL: "https://check.torproject.org/exit-addresses", Tags: TagProxy},
	{ID: "dan.me.uk-tor", URL: "https://www.dan.me.uk/torlist/", Tags: TagProxy},
	{ID: "data-center-list", URL: "https://raw.githubusercontent.com/jhassine/server-ip-addresses/refs/heads/master/data/datacenters.txt", Tags: TagIDC},
	{ID: "projecthoneypot", URL: "https://www.projecthoneypot.org/list_of_ips.php?t=d&rss=1", Format: FormatRSS},
	{ID: "tor-bulk-exit", URL: "https://check.torproject.org/torbulkexitlist", Tags: TagProxy},
	{ID: "danger.rulez.sk", URL: "https://danger.rulez.sk/projects/bruteforceblocker/blist.php"},
	// 综合恶意 IP：与下方各源重合较多（ustc 约 79%、netapi 约 65%），排在前面让重合部分保留更具体的来源 ID。
	// ustc 含 /12 级大段与保留网段（接入时均已被 firehol-level1 / spamhaus 覆盖），只采信其窄前缀
	{ID: "ustc-blackip", URL: "https://blackip.ustc.edu.cn/list.php?txt", NarrowOnly: true},
	{ID: "netapi-compromised", URL: "https://netapi.com/api2/?method=compromised&dataset_type=ip"},
	{ID: "spamhaus", URL: "https://www.spamhaus.org/drop/drop.txt"},
	{ID: "spamhaus-dropv6", URL: "https://www.spamhaus.org/drop/dropv6.txt"},
	{ID: "cinsscore", URL: "https://cinsscore.com/list/ci-badguys.txt"},
	{ID: "blocklist.de", URL: "https://lists.blocklist.de/lists/all.txt"},
	{ID: "firehol-cybercrime", URL: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/cybercrime.ipset"},
	{ID: "firehol-level1", URL: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"},
	{ID: "firehol-level2", URL: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset"},
	{ID: "firehol-level3", URL: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level3.netset"},
	{ID: "firehol-level4", URL: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level4.netset"},
	// 几乎全部已被 firehol 覆盖（feodo 100%、et-compromised 99.7%），排在其后只为给出更具体的命中原因
	{ID: "et-compromised", URL: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"},
	{ID: "feodo", URL: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"},
	{ID: "greensnow", URL: "https://blocklist.greensnow.co/greensnow.txt"},
	{ID: "binarydefense", URL: "https://www.binarydefense.com/banlist.txt"},
	{ID: "stopforumspam-toxic", URL: "https://www.stopforumspam.com/downloads/toxic_ip_cidr.txt"},
	// AbuseIPDB 置信度 100、30 天内的镜像
	{ID: "abuseipdb", URL: "https://raw.githubusercontent.com/borestad/blocklist-abuseipdb/main/abuseipdb-s100-30d.ipv4"},
	// ipsum 第 N 级 = 出现在至少 N 个黑名单中，低级别包含高级别；按升序排列使每个 IP 取到其最高级别
	{ID: "ipsum-level2", URL: "https://raw.githubusercontent.com/stamparm/ipsum/refs/heads/master/levels/2.txt"},
	{ID: "ipsum-level3", URL: "https://raw.githubusercontent.com/stamparm/ipsum/refs/heads/master/levels/3.txt"},
	{ID: "ipsum-level4", URL: "https://raw.githubusercontent.com/stamparm/ipsum/refs/heads/master/levels/4.txt"},
	{ID: "ipsum-level5", URL: "https://raw.githubusercontent.com/stamparm/ipsum/refs/heads/master/levels/5.txt"},
	{ID: "ipsum-level6", URL: "https://raw.githubusercontent.com/stamparm/ipsum/refs/heads/master/levels/6.txt"},
	{ID: "ipsum-level7", URL: "https://raw.githubusercontent.com/stamparm/ipsum/refs/heads/master/levels/7.txt"},
	{ID: "ipsum-level8", URL: "https://raw.githubusercontent.com/stamparm/ipsum/refs/heads/master/levels/8.txt"},
	// 公开代理：变化快、误报多，只标记 isProxy，不判定为风险
	{ID: "public-proxy-monosans", URL: "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/all.txt", Format: FormatHostPort, Tags: TagProxy, TagOnly: true},
	{ID: "public-proxy-speedx-http", URL: "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt", Format: FormatHostPort, Tags: TagProxy, TagOnly: true},
	{ID: "public-proxy-speedx-socks4", URL: "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt", Format: FormatHostPort, Tags: TagProxy, TagOnly: true},
	{ID: "public-proxy-speedx-socks5", URL: "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt", Format: FormatHostPort, Tags: TagProxy, TagOnly: true},

	// 可信来源：只收录厂商官方公布、专属于该服务的网段。未收录：
	// 代用户抓取的 fetcher（google-user-triggered-fetchers、chatgpt-user、perplexity-user、webpagetestbot）本质是代理；
	// 按 ASN 推算的整段（facebookbot、baidu、semrush 等）与 yandexbot（含 Yandex Cloud 租户网段）范围过大；
	// 扫描器（shodan、censys、modat）确有扫描行为；CDN/DNS 已由 data/cdn 覆盖
	trusted("googlebot"),
	trusted("google-special-crawlers"),
	trusted("bingbot"),
	trusted("applebot"),
	trusted("duckduckbot"),
	trusted("gptbot"),
	trusted("oai-searchbot"),
	trusted("claudebot"),
	trusted("perplexitybot"),
	trusted("uptimerobot"),
	trusted("pingdombot"),
	trusted("betterstack"),
	trusted("pulsetic"),
	trusted("stripewebhook"),
	trusted("paypal"),
	trusted("paddle"),
}
