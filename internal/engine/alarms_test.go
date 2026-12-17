package engine

import (
	"context"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/collect"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

func resourceObs(at time.Time, uptimeS int64) collect.Observation {
	return collect.Observation{Kind: collect.KindResource, At: at, Resource: &collect.ResourceStats{
		UptimeSeconds: uptimeS, CPULoad: 7, FreeMemory: 704_045_056, TotalMemory: 1_073_741_824,
		Version: "7.24.1 (stable)", BoardName: "hAP ax^3"}}
}

func TestRouterRebootAlarm(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	t0 := time.Unix(1_756_000_000, 0)
	if err := e.Process(ctx, resourceObs(t0, 1000)); err != nil {
		t.Fatal(err)
	}
	if err := e.Process(ctx, resourceObs(t0.Add(10*time.Second), 50)); err != nil { // uptime fell → reboot
		t.Fatal(err)
	}
	alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "router_reboot"})
	if err != nil || len(alarms) != 1 {
		t.Fatalf("alarms = %+v %v", alarms, err)
	}
	// Same boot: uptime keeps climbing from the new epoch → no duplicate.
	if err := e.Process(ctx, resourceObs(t0.Add(20*time.Second), 60)); err != nil {
		t.Fatal(err)
	}
	if alarms, _ := st.Alarms.List(ctx, store.AlarmFilter{Type: "router_reboot"}); len(alarms) != 1 {
		t.Fatalf("duplicate reboot alarm: %+v", alarms)
	}
	// Health lands in the status snapshot and the metrics table.
	if s := e.Status(); s.Health == nil || s.Health.CPULoad != 7 || s.Health.UptimeSeconds != 60 {
		t.Fatalf("status.health = %+v", s.Health)
	}
	if m, ok, _ := st.Metrics.LatestRouter(ctx); !ok || m.CPULoad != 7 {
		t.Fatalf("router metric = %+v %v", m, ok)
	}
}

func TestTelemetryGapAndRecovery(t *testing.T) {
	ctx := context.Background()
	e, st := testEngine(t)
	t0 := time.Unix(1_756_000_000, 0)
	if err := e.Process(ctx, resourceObs(t0, 1000)); err != nil {
		t.Fatal(err)
	}
	if err := e.Tick(ctx, t0.Add(3*time.Minute)); err != nil { // > 2 min without a poll
		t.Fatal(err)
	}
	alarms, err := st.Alarms.List(ctx, store.AlarmFilter{Type: "telemetry_gap"})
	if err != nil || len(alarms) != 1 {
		t.Fatalf("gap alarms = %+v %v", alarms, err)
	}
	if err := e.Tick(ctx, t0.Add(4*time.Minute)); err != nil { // still gapped: no duplicate
		t.Fatal(err)
	}
	if alarms, _ := st.Alarms.List(ctx, store.AlarmFilter{Type: "telemetry_gap"}); len(alarms) != 1 {
		t.Fatalf("duplicate gap alarm: %+v", alarms)
	}
	if err := e.Process(ctx, resourceObs(t0.Add(5*time.Minute), 1300)); err != nil { // polls resume
		t.Fatal(err)
	}
	evs, err := st.Events.List(ctx, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	var recovered bool
	for _, ev := range evs {
		if ev.Type == "telemetry_recovered" {
			recovered = true
		}
	}
	if !recovered {
		t.Fatalf("no telemetry_recovered event in %+v", evs)
	}
}
