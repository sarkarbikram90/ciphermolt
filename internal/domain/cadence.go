package domain

import "time"

func (c Criticality) Freshness() time.Duration {
	switch c {
	case "critical":
		return time.Hour
	case "high":
		return 4 * time.Hour
	case "low":
		return 72 * time.Hour
	default:
		return EvidenceTTL
	}
}
func (c Criticality) Interval() int {
	if c == "low" {
		return 86400
	}
	return int(c.Freshness().Seconds() / 4)
}

func (o *DashboardOverview) UnknownTarget() {
	o.UnknownTargets++
	o.PostureBreakdown["unknown"]++
	o.ConfidentialityBreakdown["unknown"]++
	o.AuthenticationBreakdown["unknown"]++
}
