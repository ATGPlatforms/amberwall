// Package spike holds throwaway Phase 0 measurement helpers.
package spike

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/routeros"
)

// Conntrack polls /ip/firewall/connection every interval for the given duration and
// reports latency, entry count and router CPU load per poll, plus per-source byte
// deltas (spec §8.5 algorithm) so the totals can be compared with interface counters.
func Conntrack(ctx context.Context, c routeros.Client, interval, duration time.Duration, out io.Writer) error {
	prev := map[string][2]int64{}
	totals := map[string][2]int64{}
	deadline := time.Now().Add(duration)
	for time.Now().Before(deadline) {
		start := time.Now()
		conns, err := c.Print(ctx, "ip/firewall/connection", &routeros.PrintOptions{PropList: []string{"src-address", "dst-address", "protocol", "orig-bytes", "repl-bytes"}})
		if err != nil {
			return err
		}
		lat := time.Since(start)
		res, _ := c.Print(ctx, "system/resource", &routeros.PrintOptions{PropList: []string{"cpu-load"}})
		cpu := ""
		if len(res) > 0 {
			cpu = res[0]["cpu-load"]
		}
		seen := map[string]bool{}
		for _, cn := range conns {
			key := cn["protocol"] + "|" + cn["src-address"] + "|" + cn["dst-address"]
			ob, _ := strconv.ParseInt(cn["orig-bytes"], 10, 64)
			rb, _ := strconv.ParseInt(cn["repl-bytes"], 10, 64)
			seen[key] = true
			p, ok := prev[key]
			dob, drb := ob, rb
			if ok && ob >= p[0] && rb >= p[1] {
				dob, drb = ob-p[0], rb-p[1]
			}
			prev[key] = [2]int64{ob, rb}
			src := hostOf(cn["src-address"])
			t := totals[src]
			totals[src] = [2]int64{t[0] + dob, t[1] + drb}
		}
		for k := range prev {
			if !seen[k] {
				delete(prev, k)
			}
		}
		fmt.Fprintf(out, "%s poll: %d connections, %v, cpu-load=%s%%\n", time.Now().Format("15:04:05"), len(conns), lat.Round(time.Millisecond), cpu)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval - lat):
		}
	}
	fmt.Fprintln(out, "per-source totals (up/down bytes):")
	for src, t := range totals {
		fmt.Fprintf(out, "  %-20s %12d %12d\n", src, t[0], t[1])
	}
	return nil
}

func hostOf(addrPort string) string {
	for i := len(addrPort) - 1; i >= 0; i-- {
		if addrPort[i] == ':' {
			return addrPort[:i]
		}
	}
	return addrPort
}
