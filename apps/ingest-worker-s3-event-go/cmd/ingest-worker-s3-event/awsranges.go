package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"
)

// awsRanges 保存 AWS 官方公布的 EC2 公网地址段（https://ip-ranges.amazonaws.com/ip-ranges.json）。
// 实例角色凭证从这些地址段之外调用，说明凭证被带出了 AWS。
type awsRanges struct {
	mu     sync.RWMutex
	nets   []*net.IPNet
	loaded time.Time
}

const awsIPRangesURL = "https://ip-ranges.amazonaws.com/ip-ranges.json"

var ec2Ranges = &awsRanges{}

func (r *awsRanges) ready() bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.nets) > 0
}

// contains：未加载时返回 true（宁可漏报也不误报）。
func (r *awsRanges) contains(ip net.IP) bool {
	if r == nil || ip == nil {
		return true
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.nets) == 0 {
		return true
	}
	for _, n := range r.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (r *awsRanges) set(nets []*net.IPNet) {
	r.mu.Lock()
	r.nets = nets
	r.loaded = time.Now()
	r.mu.Unlock()
}

type ipRangesDoc struct {
	Prefixes []struct {
		IPPrefix string `json:"ip_prefix"`
		Service  string `json:"service"`
	} `json:"prefixes"`
	IPv6Prefixes []struct {
		IPv6Prefix string `json:"ipv6_prefix"`
		Service    string `json:"service"`
	} `json:"ipv6_prefixes"`
}

func parseEC2Ranges(body []byte) ([]*net.IPNet, error) {
	var doc ipRangesDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	out := []*net.IPNet{}
	add := func(cidr, service string) {
		if service != "EC2" {
			return
		}
		if _, n, err := net.ParseCIDR(cidr); err == nil {
			out = append(out, n)
		}
	}
	for _, p := range doc.Prefixes {
		add(p.IPPrefix, p.Service)
	}
	for _, p := range doc.IPv6Prefixes {
		add(p.IPv6Prefix, p.Service)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no EC2 prefixes in ip-ranges.json")
	}
	return out, nil
}

func (r *awsRanges) refresh(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, awsIPRangesURL, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ip-ranges http %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	nets, err := parseEC2Ranges(body)
	if err != nil {
		return err
	}
	r.set(nets)
	log.Printf("aws ip-ranges loaded: %d EC2 prefixes", len(nets))
	return nil
}

// runRefresher：启动时加载，之后每 12 小时刷新；失败 5 分钟后重试。
func (r *awsRanges) runRefresher(ctx context.Context) {
	for {
		wait := 12 * time.Hour
		if err := r.refresh(ctx); err != nil {
			log.Printf("aws ip-ranges refresh failed: %v", err)
			wait = 5 * time.Minute
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// onceTracker：同一个 key 在 ttl 内只放行一次，防止同一被盗凭证反复刷屏。
type onceTracker struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func newOnceTracker() *onceTracker { return &onceTracker{seen: map[string]time.Time{}} }

func (o *onceTracker) first(key string, now time.Time, ttl time.Duration) bool {
	if o == nil {
		return true
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if t, ok := o.seen[key]; ok && now.Sub(t) < ttl {
		return false
	}
	if len(o.seen) > 50000 {
		for k, t := range o.seen {
			if now.Sub(t) >= ttl {
				delete(o.seen, k)
			}
		}
	}
	o.seen[key] = now
	return true
}
