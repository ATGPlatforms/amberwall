package takeover

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// TestConfirmRecordsTheInputsReviewRenderedWith is M5b spec §6.1 for the
// take-over. Version 1 records the parameters Review rendered its set with,
// so rendering the version's choices again from them, with the credentials
// Review sealed, gives exactly the set the version stores. The harness's
// syslog port is 1514, not the default, so inputs rebuilt from anything but
// the job's own configuration fail here.
func TestConfirmRecordsTheInputsReviewRenderedWith(t *testing.T) {
	ctx := context.Background()
	j, srv, _ := reviewedJob(t)
	srv.Exec = afterResetConsole(srv)
	sealed := mustActive(t, j).Creds
	if err := j.Confirm(ctx, "ajay", ConfirmPhrase, "", false); err != nil {
		t.Fatal(err)
	}
	waitForState(t, j, StateDone, 10*time.Second)
	v, ok, err := j.cfg.Store.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("current version = %v %v", ok, err)
	}
	if len(v.Inputs) == 0 {
		t.Fatal("version 1 recorded no inputs: every path that records a version records them (spec §6.1)")
	}
	var in render.Inputs
	if err := json.Unmarshal(v.Inputs, &in); err != nil {
		t.Fatalf("version 1's inputs %s: %v", v.Inputs, err)
	}
	want := render.Inputs{HostIP: "10.73.31.204", SyslogPort: 1514, SSHPublicKeyFile: SSHPublicKeyName, CertName: CertName}
	if in != want {
		t.Errorf("inputs = %+v, want %+v", in, want)
	}
	doc, err := intent.Load(v.Intent)
	if err != nil {
		t.Fatal(err)
	}
	set, err := render.Render(doc, in.Params(sealed.ServicePassword, sealed.AdminPassword))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := json.Marshal(set); err != nil || string(got) != string(v.Rendered) {
		t.Errorf("version 1's inputs do not render its stored set again (%v)", err)
	}
}

// TestATakeOverSendsTheLogToItsTarget: the take-over renders with the log's
// target, and version 1 records it, beside the address the router sees
// Amberwall's session come from.
func TestATakeOverSendsTheLogToItsTarget(t *testing.T) {
	j := New(Config{SyslogTarget: "192.168.88.254"})
	in := j.inputsFor(&store.TakeoverJob{HostIP: "192.168.88.252"})
	if in.SyslogTarget != "192.168.88.254" || in.HostIP != "192.168.88.252" {
		t.Errorf("inputs = %+v, want the log's target 192.168.88.254 beside Amberwall's address 192.168.88.252", in)
	}
}
