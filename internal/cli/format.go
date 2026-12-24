package cli

import (
	"fmt"
	"math"
	"strings"
	"text/tabwriter"
	"io"
)

func formatBytes(b float64) string {
	if b < 0 || math.IsNaN(b) || math.IsInf(b, 0) {
		return "-"
	}
	const (
		KiB = 1024.0
		MiB = 1024.0 * KiB
		GiB = 1024.0 * MiB
		TiB = 1024.0 * GiB
	)
	switch {
	case b >= TiB:
		return fmt.Sprintf("%.2f TiB", b/TiB)
	case b >= GiB:
		return fmt.Sprintf("%.1f GiB", b/GiB)
	case b >= MiB:
		return fmt.Sprintf("%.1f MiB", b/MiB)
	case b >= KiB:
		return fmt.Sprintf("%.1f KiB", b/KiB)
	default:
		return fmt.Sprintf("%.0f B", b)
	}
}

func formatDurationCountdown(secs int64) string {
	if secs <= 0 {
		return "now"
	}
	days := secs / 86400
	hours := (secs % 86400) / 3600
	mins := (secs % 3600) / 60
	if days > 0 {
		return fmt.Sprintf("%dd%dh", days, hours)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh%dm", hours, mins)
	}
	return fmt.Sprintf("%dm", max(int64(1), mins))
}

func newTableWriter(w io.Writer) *tabwriter.Writer {
	return tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
}

func dashIfEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
