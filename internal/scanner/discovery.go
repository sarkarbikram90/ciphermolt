package scanner

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
	"github.com/sarkarbikram90/keypath-discovery/internal/security"
)

// DefaultInternalDiscoveryPorts lists common enterprise TLS, STARTTLS, K8s, and SSH ports.
var DefaultInternalDiscoveryPorts = []int{443, 8443, 6443, 5432, 636, 389, 3306, 587, 22}

// InferProtocolForPort maps well-known enterprise ports to their cryptographic wire protocol.
func InferProtocolForPort(port int) domain.Protocol {
	switch port {
	case 5432:
		return domain.ProtocolPostgres
	case 25, 587:
		return domain.ProtocolSMTP
	case 389:
		return domain.ProtocolLDAP
	case 3306:
		return domain.ProtocolMySQL
	case 22:
		return domain.ProtocolSSH
	default:
		return domain.ProtocolTLS
	}
}

// SweepCIDR scans a bounded IPv4 CIDR range (max /22 = 1024 hosts) across the requested ports,
// enforcing NetworkPolicy SSRF/CIDR guardrails on every candidate IP before dialing.
func SweepCIDR(
	ctx context.Context,
	cidr string,
	ports []int,
	policy *security.NetworkPolicy,
	dialTimeout time.Duration,
) ([]domain.DiscoveredService, int, error) {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, 0, fmt.Errorf("invalid CIDR %q: %w", cidr, err)
	}
	if ipNet.IP.To4() == nil {
		return nil, 0, fmt.Errorf("CIDR sweep currently supports IPv4 ranges (got %q)", cidr)
	}

	ones, bits := ipNet.Mask.Size()
	if bits-ones > 10 { // > 1024 hosts
		return nil, 0, fmt.Errorf("CIDR %q exceeds maximum single-sweep size of /22 (1024 hosts)", cidr)
	}

	if len(ports) == 0 {
		ports = DefaultInternalDiscoveryPorts
	}
	if dialTimeout <= 0 {
		dialTimeout = 1500 * time.Millisecond
	}

	ips := expandIPv4CIDR(ipNet)
	allowedIPs := make([]string, 0, len(ips))
	for _, ip := range ips {
		if policy != nil && policy.ValidateIP(ip) != nil {
			continue
		}
		allowedIPs = append(allowedIPs, ip.String())
	}
	if len(allowedIPs) == 0 {
		return nil, 0, fmt.Errorf("all hosts in %q were blocked by configured network guardrails", cidr)
	}

	type workItem struct {
		ip   string
		port int
	}

	workCh := make(chan workItem, 256)
	go func() {
		defer close(workCh)
		for _, ip := range allowedIPs {
			for _, port := range ports {
				if port <= 0 || port > 65535 {
					continue
				}
				select {
				case <-ctx.Done():
					return
				case workCh <- workItem{ip: ip, port: port}:
				}
			}
		}
	}()

	var mu sync.Mutex
	var found []domain.DiscoveredService
	var wg sync.WaitGroup
	workers := 64
	if total := len(allowedIPs) * len(ports); total < workers {
		workers = max(1, total)
	}

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dialer := &net.Dialer{Timeout: dialTimeout}
			for item := range workCh {
				addr := net.JoinHostPort(item.ip, strconv.Itoa(item.port))
				start := time.Now()
				conn, err := dialer.DialContext(ctx, "tcp", addr)
				if err != nil {
					continue
				}
				_ = conn.Close()
				latency := int(time.Since(start).Milliseconds())

				// Best-effort PTR reverse DNS lookup for friendlier enterprise inventory names.
				host := ""
				ptrCtx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
				if names, err := net.DefaultResolver.LookupAddr(ptrCtx, item.ip); err == nil && len(names) > 0 {
					host = names[0]
					if len(host) > 0 && host[len(host)-1] == '.' {
						host = host[:len(host)-1]
					}
				}
				cancel()

				mu.Lock()
				found = append(found, domain.DiscoveredService{
					IP:        item.ip,
					Hostname:  host,
					Port:      item.port,
					Protocol:  InferProtocolForPort(item.port),
					LatencyMS: latency,
				})
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	sort.Slice(found, func(i, j int) bool {
		if found[i].IP != found[j].IP {
			return found[i].IP < found[j].IP
		}
		return found[i].Port < found[j].Port
	})

	return found, len(allowedIPs), nil
}

func expandIPv4CIDR(ipNet *net.IPNet) []net.IP {
	base := ipNet.IP.To4()
	start := binary.BigEndian.Uint32(base)
	mask := binary.BigEndian.Uint32(ipNet.Mask)
	end := (start & mask) | ^mask

	// For /32 or /31 include all; for larger subnets skip network & broadcast addresses.
	first, last := start, end
	if end-start >= 2 {
		first = start + 1
		last = end - 1
	}

	out := make([]net.IP, 0, last-first+1)
	for cur := first; cur <= last; cur++ {
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, cur)
		out = append(out, ip)
	}
	return out
}
