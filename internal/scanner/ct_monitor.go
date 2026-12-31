package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/sarkarbikram90/keypath-discovery/internal/domain"
)

// CTMonitor queries public Certificate Transparency aggregators (crt.sh) to monitor
// certificate issuance history, detect shadow subdomains, and alert on unexpected CAs.
type CTMonitor struct {
	baseURL string
	client  *http.Client
}

type crtShRow struct {
	IssuerCAID     int64  `json:"issuer_ca_id"`
	IssuerName     string `json:"issuer_name"`
	CommonName     string `json:"common_name"`
	NameValue      string `json:"name_value"`
	ID             int64  `json:"id"`
	EntryTimestamp string `json:"entry_timestamp"`
	NotBefore      string `json:"not_before"`
	NotAfter       string `json:"not_after"`
	SerialNumber   string `json:"serial_number"`
}

// NewCTMonitor initializes a Certificate Transparency log monitor.
func NewCTMonitor(baseURL string, timeout time.Duration) *CTMonitor {
	if baseURL == "" {
		baseURL = "https://crt.sh"
	}
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	return &CTMonitor{
		baseURL: strings.TrimRight(baseURL, "/"),
		client: &http.Client{
			Timeout: timeout,
		},
	}
}

// QueryDomain fetches recent CT log entries for a target hostname from crt.sh,
// deduplicating by entry ID and flagging entries whose issuer is not in expectedIssuers.
func (m *CTMonitor) QueryDomain(
	ctx context.Context,
	target domain.Target,
	limit int,
) ([]domain.CTLogEntry, error) {
	if limit <= 0 || limit > 250 {
		limit = 100
	}

	queryDomain := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(target.Hostname)), "www.")
	endpoint := fmt.Sprintf("%s/?q=%s&output=json", m.baseURL, url.QueryEscape(queryDomain))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create CT request: %w", err)
	}
	req.Header.Set("User-Agent", "Keypath-Discovery/1.0 (+https://github.com/sarkarbikram90/keypath-discovery)")
	req.Header.Set("Accept", "application/json")

	resp, err := m.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("query CT aggregator: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("CT aggregator returned HTTP %d", resp.StatusCode)
	}

	// Cap body read at 10 MB to protect worker memory on mega-domains.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil {
		return nil, fmt.Errorf("read CT response: %w", err)
	}

	var rows []crtShRow
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, fmt.Errorf("decode CT JSON: %w", err)
	}

	now := time.Now().UTC()
	seen := make(map[int64]struct{}, len(rows))
	entries := make([]domain.CTLogEntry, 0, min(len(rows), limit))

	for _, r := range rows {
		if _, dup := seen[r.ID]; dup {
			continue
		}
		seen[r.ID] = struct{}{}

		names := splitNameValues(r.NameValue)
		unexpected := isUnexpectedIssuer(r.IssuerName, target.ExpectedIssuers)

		entry := domain.CTLogEntry{
			ID:               uuid.New(),
			TargetID:         target.ID,
			DomainQueried:    queryDomain,
			CTEntryID:        r.ID,
			IssuerCAID:       r.IssuerCAID,
			IssuerName:       r.IssuerName,
			CommonName:       r.CommonName,
			NameValues:       names,
			SerialNumber:     strings.ToUpper(r.SerialNumber),
			NotBefore:        parseCTTime(r.NotBefore),
			NotAfter:         parseCTTime(r.NotAfter),
			EntryTimestamp:   parseCTTime(r.EntryTimestamp),
			UnexpectedIssuer: unexpected,
			DiscoveredAt:     now,
		}
		entries = append(entries, entry)
		if len(entries) >= limit {
			break
		}
	}

	return entries, nil
}

func splitNameValues(raw string) []string {
	if raw == "" {
		return []string{}
	}
	parts := strings.Split(raw, "\n")
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		clean := strings.TrimSpace(strings.ToLower(p))
		if clean == "" {
			continue
		}
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	return out
}

func isUnexpectedIssuer(issuerName string, expected []string) bool {
	if len(expected) == 0 {
		return false
	}
	lowerIssuer := strings.ToLower(issuerName)
	for _, exp := range expected {
		expTrim := strings.ToLower(strings.TrimSpace(exp))
		if expTrim != "" && strings.Contains(lowerIssuer, expTrim) {
			return false
		}
	}
	return true
}

func parseCTTime(s string) *time.Time {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	formats := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
	}
	for _, layout := range formats {
		if t, err := time.Parse(layout, s); err == nil {
			utc := t.UTC()
			return &utc
		}
	}
	return nil
}
