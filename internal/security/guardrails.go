package security

import (
	"fmt"
	"net"
	"strings"
)

// NetworkPolicy enforces DNS-rebinding-safe SSRF, cloud-metadata, and CIDR scope guardrails
// before any TCP, UDP/QUIC, STARTTLS, or SSH socket is dialed.
type NetworkPolicy struct {
	allowedCIDRs       []*net.IPNet
	blockedCIDRs       []*net.IPNet
	metadataCIDRs      []*net.IPNet
	privateCIDRs       []*net.IPNet
	blockCloudMetadata bool
	allowPrivateIPs    bool
}

// PolicyConfig configures network guardrails for the scanner engine and CIDR discovery.
type PolicyConfig struct {
	AllowedCIDRs       []string
	BlockedCIDRs       []string
	BlockCloudMetadata bool
	AllowPrivateIPs    bool
}

var (
	defaultMetadataCIDRStrings = []string{
		"169.254.0.0/16",    // AWS/GCP/Azure IMDS (169.254.169.254, 169.254.170.2) & IPv4 link-local
		"100.100.100.200/32", // Alibaba Cloud metadata
		"fd00:ec2::254/128", // AWS IPv6 IMDS
		"fe80::/10",         // IPv6 link-local
		"0.0.0.0/8",         // Unspecified network
		"::/128",            // IPv6 unspecified
		"224.0.0.0/4",       // IPv4 multicast
		"ff00::/8",          // IPv6 multicast
	}

	defaultPrivateCIDRStrings = []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"100.64.0.0/10", // CGNAT / Tailscale / internal mesh
		"fc00::/7",      // IPv6 ULA
		"::1/128",       // IPv6 loopback
	}
)

// NewNetworkPolicy compiles CIDR allow/block rules into a fast runtime NetworkPolicy.
func NewNetworkPolicy(cfg PolicyConfig) (*NetworkPolicy, error) {
	p := &NetworkPolicy{
		blockCloudMetadata: cfg.BlockCloudMetadata,
		allowPrivateIPs:    cfg.AllowPrivateIPs,
	}

	var err error
	if p.allowedCIDRs, err = parseCIDRs(cfg.AllowedCIDRs); err != nil {
		return nil, fmt.Errorf("invalid allowed CIDR: %w", err)
	}
	if p.blockedCIDRs, err = parseCIDRs(cfg.BlockedCIDRs); err != nil {
		return nil, fmt.Errorf("invalid blocked CIDR: %w", err)
	}
	p.metadataCIDRs, _ = parseCIDRs(defaultMetadataCIDRStrings)
	p.privateCIDRs, _ = parseCIDRs(defaultPrivateCIDRStrings)

	return p, nil
}

// DefaultEnterprisePolicy returns a safe default policy: allows RFC1918 private IPs for
// enterprise internal scanning while blocking cloud metadata & link-local SSRF targets.
func DefaultEnterprisePolicy() *NetworkPolicy {
	p, _ := NewNetworkPolicy(PolicyConfig{
		BlockCloudMetadata: true,
		AllowPrivateIPs:    true,
	})
	return p
}

// ValidateIP checks a single resolved IP against metadata, blocklist, private-IP, and allowlist rules.
func (p *NetworkPolicy) ValidateIP(ip net.IP) error {
	if p == nil {
		return nil
	}
	if ip == nil {
		return fmt.Errorf("invalid nil IP address")
	}

	if p.blockCloudMetadata && matchesAny(ip, p.metadataCIDRs) {
		return fmt.Errorf("blocked by SSRF guardrail: %s is a cloud-metadata, link-local, or reserved address", ip.String())
	}

	if matchesAny(ip, p.blockedCIDRs) {
		return fmt.Errorf("blocked by network policy denylist: %s", ip.String())
	}

	if !p.allowPrivateIPs && matchesAny(ip, p.privateCIDRs) {
		return fmt.Errorf("blocked by network policy: private/loopback IP %s is disallowed", ip.String())
	}

	if len(p.allowedCIDRs) > 0 && !matchesAny(ip, p.allowedCIDRs) {
		return fmt.Errorf("blocked by network policy: %s is outside configured KEYPATH_ALLOWED_CIDRS", ip.String())
	}

	return nil
}

// FilterIPs partitions a slice of resolved IP strings into allowed IPs and rejection reasons.
func (p *NetworkPolicy) FilterIPs(ips []string) (allowed []string, rejected []string) {
	if p == nil {
		return ips, nil
	}
	for _, raw := range ips {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if err := p.ValidateIP(ip); err != nil {
			rejected = append(rejected, err.Error())
			continue
		}
		allowed = append(allowed, raw)
	}
	return allowed, rejected
}

// PolicySummary exposes non-sensitive guardrail settings for UI visibility.
func (p *NetworkPolicy) PolicySummary() map[string]any {
	if p == nil {
		return map[string]any{"enabled": false}
	}
	allowed := make([]string, 0, len(p.allowedCIDRs))
	for _, n := range p.allowedCIDRs {
		allowed = append(allowed, n.String())
	}
	blocked := make([]string, 0, len(p.blockedCIDRs))
	for _, n := range p.blockedCIDRs {
		blocked = append(blocked, n.String())
	}
	return map[string]any{
		"enabled":              true,
		"block_cloud_metadata": p.blockCloudMetadata,
		"allow_private_ips":    p.allowPrivateIPs,
		"allowed_cidrs":        allowed,
		"blocked_cidrs":        blocked,
	}
}

func parseCIDRs(raw []string) ([]*net.IPNet, error) {
	out := make([]*net.IPNet, 0, len(raw))
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			if ip := net.ParseIP(s); ip != nil {
				if ip.To4() != nil {
					s += "/32"
				} else {
					s += "/128"
				}
			}
		}
		_, cidr, err := net.ParseCIDR(s)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", s, err)
		}
		out = append(out, cidr)
	}
	return out, nil
}

func matchesAny(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}
