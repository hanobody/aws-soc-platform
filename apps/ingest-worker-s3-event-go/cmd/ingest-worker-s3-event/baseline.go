package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

// baselineTracker 自动学习两类「正常」：
//   - 每个 IAM 用户（长期 AK）用过哪些公网 IP —— 程序用户的 IP 通常固定，换了陌生 IP 基本就是 AK 泄露
//   - 每个账号在哪些区域有过写操作 —— 泄露的凭证常被拿去冷门区域开机器挖矿
//
// 数据在 ip_baseline / region_baseline 表里，内存只做缓存；插入用 ON CONFLICT DO NOTHING RETURNING，
// 多副本并发时只有真正插入成功的那个副本会告警。学习期内只记录不告警。
type baselineTracker struct {
	store baselineStore

	mu             sync.Mutex
	ips            map[string]map[string]bool // principal -> ip
	regions        map[string]map[string]bool // account -> region
	ipSince        time.Time                  // 全局最早的 IP 记录时间
	regionSince    map[string]time.Time       // 每个账号最早的区域记录时间
	loaded         bool
	lastLoadFailed time.Time
}

type baselineStore interface {
	loadIPs(ctx context.Context) (map[string]map[string]time.Time, error)
	loadRegions(ctx context.Context) (map[string]map[string]time.Time, error)
	insertIP(ctx context.Context, principal, ip string, at time.Time, eventID string) (bool, error)
	insertRegion(ctx context.Context, account, region string, at time.Time, eventID string) (bool, error)
}

func newBaselineTracker(store baselineStore) *baselineTracker {
	return &baselineTracker{store: store, ips: map[string]map[string]bool{}, regions: map[string]map[string]bool{}, regionSince: map[string]time.Time{}}
}

func (b *baselineTracker) ensureLoaded(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.loaded {
		return nil
	}
	if time.Since(b.lastLoadFailed) < 30*time.Second {
		return fmt.Errorf("baseline load backing off")
	}
	ips, err := b.store.loadIPs(ctx)
	if err == nil {
		var regions map[string]map[string]time.Time
		regions, err = b.store.loadRegions(ctx)
		if err == nil {
			for p, set := range ips {
				b.ips[p] = map[string]bool{}
				for ip, t := range set {
					b.ips[p][ip] = true
					if b.ipSince.IsZero() || t.Before(b.ipSince) {
						b.ipSince = t
					}
				}
			}
			for a, set := range regions {
				b.regions[a] = map[string]bool{}
				for r, t := range set {
					b.regions[a][r] = true
					if s, ok := b.regionSince[a]; !ok || t.Before(s) {
						b.regionSince[a] = t
					}
				}
			}
			b.loaded = true
			return nil
		}
	}
	b.lastLoadFailed = time.Now()
	return err
}

// publicIP 只接受公网 IP；AWS 服务名（ecr.amazonaws.com）、AWS Internal、私网地址都跳过。
func publicIP(source string) string {
	ip := net.ParseIP(strings.TrimSpace(source))
	if ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

func inNets(ipStr string, nets []*net.IPNet) bool {
	ip := net.ParseIP(ipStr)
	for _, n := range nets {
		if ip != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

func (b *baselineTracker) check(ctx context.Context, rec *cloudTrailRecord, actor Actor, cfg *DetectConfig) ([]Detection, error) {
	if b == nil || actor.Class == ActorService {
		return nil, nil
	}
	if err := b.ensureLoaded(ctx); err != nil {
		return nil, err
	}
	learning := cfg.BaselineLearning
	at := rec.EventTimeParsed()
	out := []Detection{}

	// 1) 账号首次在某区域写操作
	account, region := strings.TrimSpace(rec.RecipientAccountID), strings.TrimSpace(rec.AWSRegion)
	if account != "" && region != "" {
		b.mu.Lock()
		known := b.regions[account][region]
		since, hasSince := b.regionSince[account]
		b.mu.Unlock()
		if !known {
			inserted, err := b.store.insertRegion(ctx, account, region, at, rec.EventID)
			if err != nil {
				return out, err
			}
			b.mu.Lock()
			if b.regions[account] == nil {
				b.regions[account] = map[string]bool{}
			}
			b.regions[account][region] = true
			if !hasSince {
				b.regionSince[account] = at
			}
			b.mu.Unlock()
			if inserted && hasSince && time.Since(since) >= learning {
				sev := "medium"
				if actor.Class == ActorIAMUser || actor.Class == ActorMachine {
					sev = "high"
				}
				out = append(out, Detection{Key: "region.first_use", Title: "账号首次在该区域写操作", Severity: sev,
					Detail: fmt.Sprintf("账号 %s 此前从未在 %s 有过写操作；泄露的凭证常被拿到冷门区域开机器", account, region)})
			}
		}
	}

	// 2) IAM 用户（长期 AK / 控制台密码）从新 IP 调用：不论是否在自动化白名单里
	if rec.UserIdentity.Type == "IAMUser" {
		ip := publicIP(rec.SourceIPAddress)
		user := nonEmpty(rec.UserIdentity.UserName, lastSegment(rec.UserIdentity.ARN))
		if ip != "" && user != "" && account != "" {
			principal := account + ":" + user
			b.mu.Lock()
			userIPs := b.ips[principal]
			known := userIPs[ip]
			firstForUser := len(userIPs) == 0
			globalSince := b.ipSince
			b.mu.Unlock()
			if !known {
				inserted, err := b.store.insertIP(ctx, principal, ip, at, rec.EventID)
				if err != nil {
					return out, err
				}
				b.mu.Lock()
				if b.ips[principal] == nil {
					b.ips[principal] = map[string]bool{}
				}
				b.ips[principal][ip] = true
				if b.ipSince.IsZero() {
					b.ipSince = at
				}
				b.mu.Unlock()
				learned := !globalSince.IsZero() && time.Since(globalSince) >= learning
				if inserted && learned && !inNets(ip, cfg.TrustedNets) {
					ak := rec.UserIdentity.AccessKeyID
					if firstForUser {
						out = append(out, Detection{Key: "signal.iam_user_first_seen", Title: "IAM 用户首次被使用", Severity: "medium",
							Detail: fmt.Sprintf("用户 %s（AK %s）此前没有调用记录，首次来源 IP %s", user, ak, ip)})
					} else {
						out = append(out, Detection{Key: "signal.iam_user_new_ip", Title: "IAM 用户 AK 从陌生 IP 调用", Severity: "high",
							Detail: fmt.Sprintf("用户 %s（AK %s）从未出现过的 IP %s 调用；若是正常迁移服务器可忽略，之后该 IP 不再告警", user, ak, ip)})
					}
				}
			}
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Postgres 实现

type pgBaselineStore struct{ c *Consumer }

func (s pgBaselineStore) loadIPs(ctx context.Context) (map[string]map[string]time.Time, error) {
	rows, err := s.c.db.Query(ctx, `SELECT principal_key, source_ip, first_seen FROM ip_baseline`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]time.Time{}
	for rows.Next() {
		var p, ip string
		var t time.Time
		if err := rows.Scan(&p, &ip, &t); err != nil {
			return nil, err
		}
		if out[p] == nil {
			out[p] = map[string]time.Time{}
		}
		out[p][ip] = t
	}
	return out, rows.Err()
}

func (s pgBaselineStore) loadRegions(ctx context.Context) (map[string]map[string]time.Time, error) {
	rows, err := s.c.db.Query(ctx, `SELECT account_id, region_code, first_seen FROM region_baseline`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]time.Time{}
	for rows.Next() {
		var a, r string
		var t time.Time
		if err := rows.Scan(&a, &r, &t); err != nil {
			return nil, err
		}
		if out[a] == nil {
			out[a] = map[string]time.Time{}
		}
		out[a][r] = t
	}
	return out, rows.Err()
}

func (s pgBaselineStore) insertIP(ctx context.Context, principal, ip string, at time.Time, eventID string) (bool, error) {
	tag, err := s.c.db.Exec(ctx, `INSERT INTO ip_baseline (principal_key, source_ip, first_seen, first_event_id) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
		truncate(principal, 300), ip, at, nullIfEmpty(eventID))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (s pgBaselineStore) insertRegion(ctx context.Context, account, region string, at time.Time, eventID string) (bool, error) {
	tag, err := s.c.db.Exec(ctx, `INSERT INTO region_baseline (account_id, region_code, first_seen, first_event_id) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
		account, region, at, nullIfEmpty(eventID))
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func logBaselineError(err error) {
	if err != nil && !strings.Contains(err.Error(), "backing off") {
		log.Printf("baseline check failed: %v", err)
	}
}
