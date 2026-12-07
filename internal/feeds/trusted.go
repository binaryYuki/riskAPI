package feeds

import (
	"fmt"
	"net/netip"

	"risky_ip_filter/internal/ipset"
)

// 可信源被篡改的代价远大于风险源（等于给攻击者开豁免），入表前做以下校验，不通过时整源拒收、沿用上次数据。
// 列表中的私网/bogon 条目无需过滤：判定时私网地址先于可信表返回
const (
	// narrowMinBitsV4 / narrowMinBitsV6 窄前缀的最短掩码（可信源与 NarrowOnly 源共用）；
	// 官方可信列表中最宽的为 PayPal 的 /20
	narrowMinBitsV4 = 20
	narrowMinBitsV6 = 48
	// trustedMaxEntries 单个可信源的条目上限；现有最大的 duckduckbot 约 500 条
	trustedMaxEntries = 4096
)

// checkTrusted 校验可信源数据：出现过宽前缀或条目过多时返回错误
func checkTrusted(d *feedData) error {
	if len(d.prefixes) > trustedMaxEntries {
		return fmt.Errorf("trusted source has %d entries, limit %d", len(d.prefixes), trustedMaxEntries)
	}
	for _, p := range d.prefixes {
		if minBits := narrowMinBits(p); p.Bits() < minBits {
			return fmt.Errorf("trusted source contains overly broad prefix %s (minimum /%d)", p, minBits)
		}
	}
	return nil
}

func narrowMinBits(p netip.Prefix) int {
	if p.Addr().Is6() {
		return narrowMinBitsV6
	}
	return narrowMinBitsV4
}

// dropBroad 丢弃 NarrowOnly 源中过宽的前缀并修正统计，返回丢弃条数。
// 与可信源不同，这里只丢条目不拒收整源：风险源偶有宽段属正常，只是不采信。
func (s *Store) dropBroad(d *feedData) int {
	kept := d.prefixes[:0]
	for _, p := range d.prefixes {
		if p.Bits() >= narrowMinBits(p) {
			kept = append(kept, p)
			continue
		}
		// 过宽的前缀在源里必然写成 CIDR 形式，解析时已按 CIDR 计入
		d.cidrs--
		s.stats.parsedCIDRs.Add(-1)
		if ipset.IsSpecial(p.Addr()) {
			d.special--
			s.stats.specialRanges.Add(-1)
		}
	}
	dropped := len(d.prefixes) - len(kept)
	d.prefixes = kept
	return dropped
}
