package takeover

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/reconcile"
	"github.com/ATGPlatforms/amberwall/internal/store"
)

// ErrNoSavedSettings refuses "Restore your saved settings" (spec §3.9): it
// answers 409, because nothing is wrong with the request and the state of
// things refuses it. Amberwall kept no settings when it last disconnected, or
// the version it kept is gone or holds settings this build cannot read. The
// first screen offers no restore then, so the wizard meets this only when
// something changed after it looked.
var ErrNoSavedSettings = errors.New("takeover: there are no saved settings to restore")

// RestoreOffer is Status.Restore: the settings "Restore your saved settings"
// would put back (spec §3.9).
type RestoreOffer struct {
	// Version is the version render.restore_version names, and SavedAt is
	// when it was recorded, so the wizard can say when they were saved.
	Version int64     `json:"version"`
	SavedAt time.Time `json:"savedAt"`
	// Left holds one sentence per thing the restore leaves out because no
	// field on the settings screen could clear it: a band the router has no
	// radio for, a port the router lacks (Any MikroTik spec D1).
	Left []string `json:"left,omitempty"`
}

// Problem is one entry of Status.Problems: the field, named by the keys on the
// way to it, and the household sentence. It is the shape the API answers a
// refusal's problems in (openapi.json's Refusal), so the wizard places both the
// same way. The rule's id and the offending value stay on the server.
type Problem struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

// problemsOf is what Status.Problems carries for problems.
func problemsOf(problems []intent.Problem) []Problem {
	var out []Problem
	for _, p := range problems {
		out = append(out, Problem{Path: p.Path, Message: p.Message})
	}
	return out
}

// restoreOffer is the first screen's offer (spec §3.9): present while the job
// is at its first screen — step 1 done, on a router Amberwall may set up, and
// no settings chosen yet, and the look not stale — whenever
// render.restore_version names settings this build can read. Left says what
// restoring them would leave out, so the wizard can say so before the
// household chooses.
func (j *Job) restoreOffer(ctx context.Context, job store.TakeoverJob) *RestoreOffer {
	if State(job.State) != StatePreflight {
		return nil
	}
	// A stale look is offered nothing (review R9): fitted against its
	// partless facts, Left would name every network gone — a false story —
	// and RestoreSaved refuses the job anyway; the stale card asks for a new
	// look.
	if staleFacts(job) {
		return nil
	}
	pf, _ := preflightOf(&job)
	if pf.Blocker != "" {
		return nil
	}
	_, v, err := j.savedSettings(ctx)
	if err != nil {
		if !errors.Is(err, ErrNoSavedSettings) {
			slog.Error("could not read the saved settings to offer them", "err", err)
		}
		return nil
	}
	// The offer says what a restore would leave out: fit a copy, not the
	// saved settings themselves — RestoreSaved fits the real ones when the
	// household chooses them.
	probe, err := intent.Load(v.Intent)
	if err != nil {
		slog.Error("could not read the saved settings to say what a restore would leave out", "err", err)
		return nil
	}
	return &RestoreOffer{Version: v.ID, SavedAt: v.At, Left: fitSaved(probe, pf.Hardware)}
}

// savedSettings reads the settings render.restore_version names: the version
// the router was running when Amberwall last disconnected from it (⚑2). It
// answers ErrNoSavedSettings when there are none to offer: nothing was kept,
// or the version kept is gone, or its settings are ones this build cannot read
// (a newer Amberwall's, say). The last two are logged; the household is
// offered a fresh start alone.
func (j *Job) savedSettings(ctx context.Context) (*intent.Document, store.Version, error) {
	kept, ok, err := j.cfg.Store.Settings.Get(ctx, reconcile.SettingRestoreVersion)
	if err != nil {
		return nil, store.Version{}, err
	}
	if !ok {
		return nil, store.Version{}, ErrNoSavedSettings
	}
	id, err := strconv.ParseInt(kept, 10, 64)
	if err != nil {
		slog.Warn("the saved settings name no version", "setting", reconcile.SettingRestoreVersion, "value", kept)
		return nil, store.Version{}, ErrNoSavedSettings
	}
	v, found, err := j.cfg.Store.Versions.Get(ctx, id)
	if err != nil || !found {
		slog.Warn("the saved settings' version cannot be read", "version", id, "err", err)
		return nil, store.Version{}, ErrNoSavedSettings
	}
	doc, err := intent.Load(v.Intent)
	if err != nil {
		slog.Warn("the saved settings cannot be read by this version of Amberwall", "version", id, "err", err)
		return nil, store.Version{}, ErrNoSavedSettings
	}
	return doc, v, nil
}

// RestoreSaved is the first screen's "Restore your saved settings" (spec
// §3.9). The set-up's settings become the ones render.restore_version names,
// in place of the defaults Start offered, and the job moves on to configured:
// the choice is made, and the wizard's next screen is the settings.
//
// Two things are not restored. This Amberwall computer's management settings
// come from the preflight, as in a fresh set-up: exactly the two Start fills in
// (managementFromWan and managementSources), because the computer may sit
// somewhere else on the network now. And the settings are fitted to this
// router's part first (fitSaved): the two misfits no field on the settings
// screen could clear are left out, and the rest of what doesn't fit is listed
// in the answer's Problems, in place, with PutIntent and Review refusing the
// settings until it is fixed (checkAgainstRouter).
//
// The Wi-Fi passwords come back as saved. They are stored with the settings
// and masked in the answer like every other read (statusOf), and a PutIntent
// that sends the placeholders back keeps them (carrySecretsForward).
func (j *Job) RestoreSaved(ctx context.Context, user string) (Status, error) {
	// opMu from the read to the write, like PutIntent: Review accepts a job
	// at the first screen, so a restore beside the guard is dropped by the
	// Review's write-back.
	j.opMu.Lock()
	defer j.opMu.Unlock()
	job, ok, err := j.cfg.Store.Takeover.Active(ctx)
	if err != nil {
		return Status{}, err
	}
	if !ok {
		return Status{}, ErrNoJob
	}
	// The first screen's choice: made once, before any settings were saved
	// for this set-up, on a router Amberwall may set up.
	pf, _ := preflightOf(&job)
	if State(job.State) != StatePreflight || pf.Blocker != "" {
		return Status{}, ErrWrongState
	}
	if staleFacts(job) {
		return Status{}, ErrFactsOutOfDate
	}
	doc, _, err := j.savedSettings(ctx)
	if err != nil {
		return Status{}, err
	}
	fitSaved(doc, pf.Hardware)
	doc.Security.ManagementFromWan = pf.ManagementFromWan
	doc.Security.ManagementSources = managementSourcesFor(pf.Host, job.HostIP)
	if doc.Security.ManagementSources == nil {
		// As intent.Defaults writes it.
		doc.Security.ManagementSources = []string{}
	}
	raw, err := doc.CanonicalJSON()
	if err != nil {
		return Status{}, err
	}
	job.Intent = raw
	// The address the wizard reconnects to after the reset, as PutIntent
	// records it: the saved settings may have moved the main network.
	job.Gateway = mainGateway(doc)
	job.State = string(StateConfigured)
	job.User = user
	job.UpdatedAt = j.cfg.Now()
	saved, err := j.cfg.Store.Takeover.Put(ctx, job)
	if err != nil {
		return Status{}, err
	}
	return j.statusOf(saved), nil
}

// fitSaved fits a saved document onto the router's hardware: the part
// becomes the router's, and the two misfits no field can clear are left out
// — a band the router has no radio for (its radio entry goes, the band
// leaves every Wi-Fi network, and a network left with no band goes) and a
// port the router lacks (it leaves its network). Whatever else does not fit
// stays, to be listed in place (routerProblems). Left says what went, in the
// spec's words, one sentence per thing left out: a network that keeps the
// other band "won't come back on 5 GHz"; one left with no band "won't come
// back" — no band comes back to name.
func fitSaved(doc *intent.Document, hw intent.Hardware) (left []string) {
	doc.Router.Hardware = hw
	if len(hw.Radios) == 0 && len(doc.Wifi.Radios) > 0 {
		// The radios go either way; the sentence needs a network to lose, so
		// with no SSIDs it is no sentence at all (review R11).
		if len(doc.Wifi.SSIDs) > 0 {
			names := make([]string, 0, 2)
			for _, s := range doc.Wifi.SSIDs {
				names = append(names, s.Name)
			}
			left = append(left, wifiAllGone(names))
		}
		doc.Wifi.Radios, doc.Wifi.SSIDs = map[string]intent.Radio{}, []intent.SSID{}
		return left
	}
	for _, band := range []string{"2g", "5g"} {
		if _, ok := hw.Radios[band]; ok {
			continue
		}
		if _, had := doc.Wifi.Radios[band]; !had {
			continue
		}
		delete(doc.Wifi.Radios, band)
		kept := doc.Wifi.SSIDs[:0]
		for _, s := range doc.Wifi.SSIDs {
			bands := make([]string, 0, len(s.Bands))
			for _, b := range s.Bands {
				if b != band {
					bands = append(bands, b)
				}
			}
			if len(bands) == 0 {
				// No band comes back: the sentence names no band.
				left = append(left, s.Name+" won't come back: this router has no "+
					intent.BandWords[band]+" radio.")
				continue
			}
			if len(bands) < len(s.Bands) {
				// The network keeps the other band: the sentence names the
				// lost one.
				left = append(left, s.Name+" won't come back on "+intent.BandWords[band]+
					": this router has no "+intent.BandWords[band]+" radio.")
			}
			s.Bands = bands
			kept = append(kept, s)
		}
		doc.Wifi.SSIDs = kept
	}
	for i := range doc.Networks {
		n := &doc.Networks[i]
		name := n.Name
		if name == "" {
			name = n.Key
		}
		kept := n.Ports[:0]
		for _, port := range n.Ports {
			if slices.Contains(hw.Ports, port) {
				kept = append(kept, port)
				continue
			}
			left = append(left, "Port "+port+" won't come back to "+name+
				": this router has no "+port+".")
		}
		n.Ports = kept
	}
	return left
}

// wifiAllGone is the all-Wi-Fi sentence: "Your Wi-Fi networks Home and Guest
// won't come back: this router has no Wi-Fi Amberwall can set up." — the
// spec's plural example, and its singular for one network.
func wifiAllGone(names []string) string {
	if len(names) == 1 {
		return "Your Wi-Fi network " + names[0] + " won't come back: this router has no Wi-Fi Amberwall can set up."
	}
	return "Your Wi-Fi networks " + strings.Join(names, " and ") +
		" won't come back: this router has no Wi-Fi Amberwall can set up."
}
