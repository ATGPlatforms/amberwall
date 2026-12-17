package reconcile

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/routeros"
	"github.com/ATGPlatforms/amberwall/internal/store"
	"github.com/ATGPlatforms/amberwall/internal/vpnkeys"
)

// vpnOffDoc is the household's document with WireGuard switched off and no
// key: what EnableVPN meets the first time. The fixture ships enabled, so
// starting from it verbatim would mask an EnableVPN that changes nothing.
func vpnOffDoc(t *testing.T) *intent.Document {
	t.Helper()
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.VPN.WireGuard = intent.WireGuard{Enabled: false, ListenPort: 13231,
		Subnet: "10.44.0.0/24", Endpoint: intent.Endpoint{Mode: "manual"},
		Peers: []intent.Peer{}}
	return doc
}

// parkDoc replaces the draft with doc, the way the screens' own PutDraft
// does, so a VPN test starts from a document it controls.
func parkDoc(t *testing.T, m *Manager, doc *intent.Document) {
	t.Helper()
	yaml, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.PutDraft(context.Background(), "ajay", string(yaml)); err != nil {
		t.Fatal(err)
	}
}

// parkedDoc reads the raw draft back from the store. Manager.Draft redacts
// the router's private key for the API, and these tests must see it.
func parkedDoc(t *testing.T, st *store.Store) intent.Document {
	t.Helper()
	d, ok, err := st.Drafts.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("no draft is parked")
	}
	doc, err := intent.Load(d.Intent)
	if err != nil {
		t.Fatal(err)
	}
	return *doc
}

// TestEnableVPNParksADraftAndGeneratesTheRouterKey is the parked path itself:
// the draft is what changes, the router is not touched. A first enable has no
// key in the document, so EnableVPN generates one.
func TestEnableVPNParksADraftAndGeneratesTheRouterKey(t *testing.T) {
	ctx := context.Background()
	m, st, f := managedManager(t)
	_ = m.DeleteDraft(ctx)
	parkDoc(t, m, vpnOffDoc(t))
	writes := len(f.Calls)

	if _, err := m.EnableVPN(ctx, "ajay", EnableVPNInput{
		EndpointMode: "manual", EndpointHost: "home.example.net"}); err != nil {
		t.Fatal(err)
	}
	wg := parkedDoc(t, st).VPN.WireGuard
	if !wg.Enabled {
		t.Fatal("the drafted document does not have the VPN switched on")
	}
	raw, err := base64.StdEncoding.DecodeString(wg.PrivateKey)
	if err != nil {
		t.Fatalf("the generated private key is not base64: %v", err)
	}
	if len(raw) != 32 {
		t.Fatalf("the generated private key is %d bytes, want 32", len(raw))
	}
	for _, c := range f.Calls[writes:] {
		if strings.HasPrefix(c, "add ") || strings.HasPrefix(c, "set ") {
			t.Errorf("EnableVPN wrote to the router: %q", c)
		}
	}
}

// TestEnableVPNKeepsAnExistingRouterKey is the identity rule: re-enabling a
// previously configured VPN must keep its key, because a regenerated server
// key silently invalidates every peer config already handed out.
func TestEnableVPNKeepsAnExistingRouterKey(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	doc := loadDoc(t, "hap-ax3-home.yaml")
	want := doc.VPN.WireGuard.PrivateKey
	doc.VPN.WireGuard.Enabled = false
	parkDoc(t, m, doc)

	if _, err := m.EnableVPN(ctx, "ajay", EnableVPNInput{
		EndpointMode: "manual", EndpointHost: "home.example.net"}); err != nil {
		t.Fatal(err)
	}
	if got := parkedDoc(t, st).VPN.WireGuard.PrivateKey; got != want {
		t.Fatalf("re-enabling replaced the router key: got %q, want the original %q", got, want)
	}
}

// TestEnableVPNRequiresAnEndpointMode is decision 3: the mode has no default,
// so a call without one is a refusal, and nothing is parked.
func TestEnableVPNRequiresAnEndpointMode(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	parkDoc(t, m, vpnOffDoc(t))

	_, err := m.EnableVPN(ctx, "ajay", EnableVPNInput{EndpointHost: "home.example.net"})
	if !errors.Is(err, ErrInvalidIntent) {
		t.Fatalf("no endpoint mode = %v, want a refusal", err)
	}
	if !strings.Contains(err.Error(), "endpoint mode") {
		t.Errorf("the refusal says %q, which does not tell the caller what was wrong", err)
	}
	if wg := parkedDoc(t, st).VPN.WireGuard; wg.Enabled {
		t.Fatal("a refused enable still parked an enabled draft")
	}
}

// TestEnableVPNRequiresAHostForAManualEndpoint is one term of the mode/host
// AND: a manual endpoint without a host is a config that cannot work.
func TestEnableVPNRequiresAHostForAManualEndpoint(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	parkDoc(t, m, vpnOffDoc(t))

	if _, err := m.EnableVPN(ctx, "ajay", EnableVPNInput{EndpointMode: "manual"}); !errors.Is(err, ErrInvalidIntent) {
		t.Fatalf("manual with no host = %v, want a refusal", err)
	}
	if wg := parkedDoc(t, st).VPN.WireGuard; wg.Enabled {
		t.Fatal("a refused enable still parked an enabled draft")
	}
}

// TestEnableVPNCloudNeedsNoHostInTheDocument is the other term of that AND:
// with MikroTik's DDNS the endpoint is router-derived state, read from
// /ip/cloud (M4b spec §7), never document configuration — so the enable
// stores the mode and NO host, and what the household reaches is whatever
// name the router has been given, resolved at read time (see
// TestAddPeerOnACloudEndpointUsesTheDiscoveredName).
func TestEnableVPNCloudNeedsNoHostInTheDocument(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	parkDoc(t, m, vpnOffDoc(t))

	if _, err := m.EnableVPN(ctx, "ajay", EnableVPNInput{EndpointMode: "mikrotik-cloud"}); err != nil {
		t.Fatal(err)
	}
	ep := parkedDoc(t, st).VPN.WireGuard.Endpoint
	if ep.Mode != "mikrotik-cloud" || ep.Host != "" {
		t.Fatalf("endpoint = %+v, want mode mikrotik-cloud with no host in the document", ep)
	}
}

// TestEnableVPNKeepsTheDocumentDefaultsWhenPortAndSubnetAreUnset is the
// zero-value rule: 0 and "" mean "keep what the document has", not "set the
// field to zero".
func TestEnableVPNKeepsTheDocumentDefaultsWhenPortAndSubnetAreUnset(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	parkDoc(t, m, vpnOffDoc(t))

	if _, err := m.EnableVPN(ctx, "ajay", EnableVPNInput{
		EndpointMode: "manual", EndpointHost: "home.example.net"}); err != nil {
		t.Fatal(err)
	}
	wg := parkedDoc(t, st).VPN.WireGuard
	if wg.ListenPort != 13231 || wg.Subnet != "10.44.0.0/24" {
		t.Fatalf("listenPort = %d, subnet = %q; want the document's 13231 and 10.44.0.0/24",
			wg.ListenPort, wg.Subnet)
	}
}

// TestApplyingTheVPNDraftRecordsTheVersion is why migration 0012 exists:
// finishApply copies the draft's source onto the version it records, and a
// source the versions CHECK does not list makes recordVersion fail — which
// finishApply demotes to a warning, so the apply reports success while no
// version ever becomes current. The assertion is on the current version, not
// on the apply's own result, because the apply's own result is the thing that
// lies.
func TestApplyingTheVPNDraftRecordsTheVersion(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	parkDoc(t, m, vpnOffDoc(t))
	if _, err := m.EnableVPN(ctx, "ajay", EnableVPNInput{
		EndpointMode: "manual", EndpointHost: "home.example.net"}); err != nil {
		t.Fatal(err)
	}

	p, err := m.Preview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The Fake has no SSH server for safe mode's own connection, so the apply
	// runs on the recording guard, exactly as TestApplySucceedsAndRecordsVersionTwo does.
	m.cfg.Pause = func() {}
	m.cfg.Resume = func() {}
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
	if err := m.StartApply(ctx, "ajay", p.LiveHash, false); err != nil {
		t.Fatal(err)
	}
	state := waitForApply(t, m)
	if !state.Result.OK {
		t.Fatalf("apply = %+v", state.Result)
	}
	cur, ok, err := st.Versions.Current(ctx)
	if err != nil || !ok {
		t.Fatalf("no current version after applying the VPN draft: %+v %v", cur, err)
	}
	if cur.Source != "vpn" || cur.State != "applied" {
		t.Fatalf("current version after applying the VPN draft = source %q state %q, want vpn/applied", cur.Source, cur.State)
	}
}

// TestDisableVPNWithNothingToChangeIsRefused pins the PatchRules convention
// the toggle shares: a change that changes nothing is a refusal, not an empty
// draft.
func TestDisableVPNWithNothingToChangeIsRefused(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	parkDoc(t, m, vpnOffDoc(t))

	if _, err := m.DisableVPN(ctx, "ajay"); !errors.Is(err, ErrInvalidIntent) {
		t.Fatalf("disable with the VPN already off = %v, want a refusal", err)
	}
	if wg := parkedDoc(t, st).VPN.WireGuard; wg.Enabled {
		t.Fatal("a refused disable parked an enabled draft")
	}
}

// TestDisableVPNKeepsThePeers is the reverse toggle: switching off parks a
// draft with enabled false, and the peers stay so that re-enabling does not
// silently destroy them.
func TestDisableVPNKeepsThePeers(t *testing.T) {
	ctx := context.Background()
	m, st, _ := managedManager(t)
	_ = m.DeleteDraft(ctx)
	before := loadDoc(t, "hap-ax3-home.yaml")
	parkDoc(t, m, before)

	if _, err := m.DisableVPN(ctx, "ajay"); err != nil {
		t.Fatal(err)
	}
	wg := parkedDoc(t, st).VPN.WireGuard
	if wg.Enabled {
		t.Fatal("the drafted document still has the VPN switched on")
	}
	if !reflect.DeepEqual(wg.Peers, before.VPN.WireGuard.Peers) {
		t.Fatalf("disabling changed the peers:\n got %+v\nwant %+v", wg.Peers, before.VPN.WireGuard.Peers)
	}
}

// --- Task 7: the instant path ---

// vpnManager returns a manager whose current version carries the fixture
// document with the endpoint host a household would have given it, and a
// Fake whose router already matches that document — the state a household is
// in when it adds a peer. tune adjusts the document before it is both
// adopted and mirrored onto the Fake; wrap interposes a client
// (failingClient) between the manager and the Fake.
func vpnManager(t *testing.T, tune func(*intent.Document), wrap func(routeros.Client) routeros.Client) (*Manager, *store.Store, *routeros.Fake) {
	t.Helper()
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.VPN.WireGuard.Endpoint = intent.Endpoint{Mode: "manual", Host: "home.example.net"}
	if tune != nil {
		tune(doc)
	}
	set := mustRenderWith(t, doc, testParams)
	f := fakeFromSet(t, set)
	seedFacts(t, f, doc)
	// The same stand-in status managedManager patches in — the renderer never
	// writes these rows, and the apply's probe reads them; board-name because
	// Adopt's facts read (Any MikroTik spec D1) names the board here too. The
	// wifi name patch exists for the same reason it does there: a physical
	// radio's row is set by name, so the mirrored live row carries no name
	// property.
	f.Tables["system/resource"] = []routeros.Object{{".id": "*0", "uptime": "1d", "version": "7.24.1 (stable)", "board-name": "hAP ax^3"}}
	f.Tables["ip/route"] = append(f.Tables["ip/route"], routeros.Object{".id": "*r0",
		"dst-address": "0.0.0.0/0", "gateway": "10.0.0.1", "active": "true", "disabled": "false", "dynamic": "true"})
	f.Tables["system/device-mode"] = []routeros.Object{{"mode": "advanced"}}
	byComment := map[string]string{}
	for _, o := range set.Objects {
		if o.Menu == "/interface/wifi" && o.Key != "" && o.Target != "" {
			byComment["aw:"+o.Key] = o.Target
		}
	}
	for i, row := range f.Tables["interface/wifi"] {
		if row["name"] == "" {
			if name, ok := byComment[row["comment"]]; ok {
				f.Tables["interface/wifi"][i]["name"] = name
			}
		}
		f.Tables["interface/wifi"][i]["running"] = "true"
	}
	client := routeros.Client(f)
	if wrap != nil {
		client = wrap(client)
	}
	m, st := testManager(t, client)
	yaml, err := doc.YAML()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Adopt(context.Background(), "ajay", AdoptRequest{
		Intent: string(yaml), HostIP: "192.168.88.10", CertName: "aw-rest", SSHKeyFile: "amberwall.pub"}); err != nil {
		t.Fatal(err)
	}
	_ = m.DeleteDraft(context.Background())
	return m, st, f
}

// instantApply lets an instant apply run on the recording guard, exactly as
// TestApplyingTheVPNDraftRecordsTheVersion does: the Fake has no SSH server
// for safe mode's own connection.
func instantApply(t *testing.T, m *Manager) {
	t.Helper()
	m.cfg.Pause = func() {}
	m.cfg.Resume = func() {}
	m.newGuard = func(GuardKind, int64) Guard { return &recordingGuard{kind: GuardSafeMode} }
}

// currentDocOf reads the current version's document from the store — the
// document an instant apply records, never the parked draft.
func currentDocOf(t *testing.T, st *store.Store) intent.Document {
	t.Helper()
	v, ok, err := st.Versions.Current(context.Background())
	if err != nil || !ok {
		t.Fatalf("no current version: %+v %v", v, err)
	}
	doc, err := intent.Load(v.Intent)
	if err != nil {
		t.Fatal(err)
	}
	return *doc
}

// wroteTo reports whether the Fake received a write after offset, so a
// refusal can prove it applied nothing.
func wroteTo(f *routeros.Fake, offset int) bool {
	for _, c := range f.Calls[offset:] {
		if strings.HasPrefix(c, "add ") || strings.HasPrefix(c, "set ") ||
			strings.HasPrefix(c, "remove ") || strings.HasPrefix(c, "move ") {
			return true
		}
	}
	return false
}

// configField reads one "Name = value" line out of a rendered client config.
func configField(t *testing.T, config, name string) string {
	t.Helper()
	for _, line := range strings.Split(config, "\n") {
		if v, ok := strings.CutPrefix(line, name+" = "); ok {
			return v
		}
	}
	t.Fatalf("config has no %s line:\n%s", name, config)
	return ""
}

// TestAddPeerAppliesThenReturnsTheConfig pins the ordering rule: the Fake
// received the peer, and only then does the caller hold a config — one that
// names the applied peer's keypair, the /32 the allocator chose, the gateway
// as DNS, the router's public key from the document, and the endpoint.
func TestAddPeerAppliesThenReturnsTheConfig(t *testing.T) {
	ctx := context.Background()
	m, st, f := vpnManager(t, nil, nil)
	instantApply(t, m)
	before := len(f.Calls)

	created, err := m.AddPeer(ctx, "ajay", "Phone", true)
	if err != nil {
		t.Fatal(err)
	}
	sawAdd := false
	for _, c := range f.Calls[before:] {
		if c == "add interface/wireguard/peers" {
			sawAdd = true
		}
	}
	if !sawAdd {
		t.Fatalf("the Fake never received a peer add: %v", f.Calls[before:])
	}
	peers := currentDocOf(t, st).VPN.WireGuard.Peers
	if len(peers) != 2 {
		t.Fatalf("the document holds %d peers, want 2", len(peers))
	}
	p := peers[len(peers)-1]
	if p.Key != created.Key || p.Name != "Phone" {
		t.Fatalf("document peer = key %q name %q, want the created key %q named Phone", p.Key, p.Name, created.Key)
	}
	// The config's private key is the one the router registered: the pair
	// derived from it must equal the applied peer's public key.
	priv := configField(t, created.Config, "PrivateKey")
	pub, err := vpnkeys.PublicKeyOf(priv)
	if err != nil {
		t.Fatal(err)
	}
	if pub != p.PublicKey {
		t.Fatalf("the config's keypair does not match the applied peer: %s vs %s", pub, p.PublicKey)
	}
	routerPub, err := vpnkeys.PublicKeyOf(currentDocOf(t, st).VPN.WireGuard.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Address = " + p.Address + "\n",
		"DNS = 10.44.0.1\n",
		"PublicKey = " + routerPub + "\n",
		"Endpoint = home.example.net:13231\n",
	} {
		if !strings.Contains(created.Config, want) {
			t.Errorf("config is missing %q:\n%s", want, created.Config)
		}
	}
}

// TestAddPeerShowsNoConfigWhenTheApplyFails is the task's central test: a
// private key shown for a peer the router does not hold is a config that
// silently never works and can never be regenerated, so a refused add
// returns an error, a zero PeerCreated, and a document with no new peer.
func TestAddPeerShowsNoConfigWhenTheApplyFails(t *testing.T) {
	ctx := context.Background()
	var fc *failingClient
	m, st, _ := vpnManager(t, nil, func(c routeros.Client) routeros.Client {
		fc = &failingClient{Client: c, failOn: 1}
		return fc
	})
	instantApply(t, m)

	created, err := m.AddPeer(ctx, "ajay", "Phone", true)
	if want := `adding peer "Phone" failed: `; err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("a refused add = %v, want an error beginning %q", err, want)
	}
	if created != (PeerCreated{}) {
		t.Fatalf("a refused add returned a config: %+v", created)
	}
	if peers := currentDocOf(t, st).VPN.WireGuard.Peers; len(peers) != 1 {
		t.Fatalf("a refused add changed the document: %+v", peers)
	}
}

// TestAddPeerAllowLanTrueAllowsTheHomeSubnets is the "reach my home network"
// row of §4.2's table: every network subnet in the document, plus the VPN
// subnet.
func TestAddPeerAllowLanTrueAllowsTheHomeSubnets(t *testing.T) {
	ctx := context.Background()
	m, _, _ := vpnManager(t, nil, nil)
	instantApply(t, m)

	created, err := m.AddPeer(ctx, "ajay", "Phone", true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(created.Config, "AllowedIPs = 192.168.88.0/24, 192.168.20.0/24, 10.44.0.0/24\n") {
		t.Fatalf("AllowedIPs does not name every network subnet plus the VPN subnet:\n%s", created.Config)
	}
}

// TestAddPeerAllowLanFalseRoutesEverything is the other row of §4.2's table:
// "only use my home internet connection" is a full tunnel.
func TestAddPeerAllowLanFalseRoutesEverything(t *testing.T) {
	ctx := context.Background()
	m, _, _ := vpnManager(t, nil, nil)
	instantApply(t, m)

	created, err := m.AddPeer(ctx, "ajay", "Phone", false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(created.Config, "AllowedIPs = 0.0.0.0/0\n") {
		t.Fatalf("AllowedIPs is not the full tunnel:\n%s", created.Config)
	}
}

// TestAddPeerLeavesAHandEditElsewhereAlone is launch-safety spec O3's VPN
// row: somebody changed the main network's lease time on the router by hand,
// and a peer added afterwards plans its own row and nothing else. The edit
// stays on the router, and the drift check still reports it.
func TestAddPeerLeavesAHandEditElsewhereAlone(t *testing.T) {
	ctx := context.Background()
	m, _, f := vpnManager(t, nil, nil)
	instantApply(t, m)
	handEdit(t, f, "ip/dhcp-server", "aw:net:main:dhcp", "lease-time", "30m")

	created, err := m.AddPeer(ctx, "ajay", "Phone", true)
	if err != nil {
		t.Fatal(err)
	}
	ops := waitForApply(t, m).Result.Ops
	if len(ops) != 1 || !strings.HasPrefix(ops[0], "/interface/wireguard/peers add aw:vpn:peer:"+created.Key+" ") {
		t.Errorf("ops = %q, want the peer's own row alone", ops)
	}
	if got := routerRow(f, "ip/dhcp-server", "aw:net:main:dhcp")["lease-time"]; got != "30m" {
		t.Errorf("the router's lease time = %q, want the hand edit's 30m kept", got)
	}
	rep, err := m.Drift(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Items) != 1 || rep.Items[0].Menu != "/ip/dhcp-server" || rep.Items[0].Kind != DriftChanged {
		t.Errorf("drift = %+v, want the hand-edited lease time alone", rep.Items)
	}
}

// TestAddPeerMintsAUniqueKeyOnCollision is MintKey's suffix rule at work:
// two peers named "Phone" cannot share an intent key, because the key is
// what the renderer's comment and the status table both hang off.
func TestAddPeerMintsAUniqueKeyOnCollision(t *testing.T) {
	ctx := context.Background()
	m, st, _ := vpnManager(t, nil, nil)
	instantApply(t, m)

	first, err := m.AddPeer(ctx, "ajay", "Phone", true)
	if err != nil {
		t.Fatal(err)
	}
	second, err := m.AddPeer(ctx, "ajay", "Phone", true)
	if err != nil {
		t.Fatal(err)
	}
	if first.Key != "phone" || second.Key != "phone-2" {
		t.Fatalf("keys = %q, %q; want phone and phone-2", first.Key, second.Key)
	}
	if peers := currentDocOf(t, st).VPN.WireGuard.Peers; len(peers) != 3 {
		t.Fatalf("the document holds %d peers, want 3", len(peers))
	}
}

// TestAddPeerRefusesWhenTheVPNIsOff is ErrVPNNotEnabled's reason: a config
// naming a WireGuard the router does not have is one that cannot work.
func TestAddPeerRefusesWhenTheVPNIsOff(t *testing.T) {
	ctx := context.Background()
	m, _, f := vpnManager(t, func(d *intent.Document) { d.VPN.WireGuard.Enabled = false }, nil)
	before := len(f.Calls)

	if _, err := m.AddPeer(ctx, "ajay", "Phone", true); !errors.Is(err, ErrVPNNotEnabled) {
		t.Fatalf("AddPeer with the VPN off = %v, want ErrVPNNotEnabled", err)
	}
	if wroteTo(f, before) {
		t.Errorf("a refused add wrote to the router: %v", f.Calls[before:])
	}
}

// TestAddPeerRefusesWhenTheEndpointHasNoHost is ErrNoEndpointYet's reason:
// with MikroTik DDNS the router has not been given its name yet, and a
// config with an empty endpoint is one that cannot work.
func TestAddPeerRefusesWhenTheEndpointHasNoHost(t *testing.T) {
	ctx := context.Background()
	m, _, f := vpnManager(t, func(d *intent.Document) {
		d.VPN.WireGuard.Endpoint = intent.Endpoint{Mode: "mikrotik-cloud"}
	}, nil)
	before := len(f.Calls)

	if _, err := m.AddPeer(ctx, "ajay", "Phone", true); !errors.Is(err, ErrNoEndpointYet) {
		t.Fatalf("AddPeer with no endpoint host = %v, want ErrNoEndpointYet", err)
	}
	if wroteTo(f, before) {
		t.Errorf("a refused add wrote to the router: %v", f.Calls[before:])
	}
}

// TestAddPeerOnACloudEndpointUsesTheDiscoveredName is the working state the
// cloud mode always should have had (M4b spec §7): the document carries no
// host, the engine has discovered the router's DDNS name from /ip/cloud, and
// a peer added now gets a config whose Endpoint line carries THAT name — the
// name the household's device will actually dial, never an empty string.
func TestAddPeerOnACloudEndpointUsesTheDiscoveredName(t *testing.T) {
	ctx := context.Background()
	m, _, f := vpnManager(t, func(d *intent.Document) {
		d.VPN.WireGuard.Endpoint = intent.Endpoint{Mode: "mikrotik-cloud"}
	}, nil)
	m.cfg.CloudName = func() string { return "abc123.sn.mynetname.net" }
	instantApply(t, m)
	before := len(f.Calls)

	created, err := m.AddPeer(ctx, "ajay", "Phone", true)
	if err != nil {
		t.Fatal(err)
	}
	if !wroteTo(f, before) {
		t.Fatal("a cloud-mode add with a discovered name wrote nothing to the router")
	}
	if endpoint := configField(t, created.Config, "Endpoint"); endpoint != "abc123.sn.mynetname.net:13231" {
		t.Fatalf("config Endpoint = %q, want abc123.sn.mynetname.net:13231", endpoint)
	}
}

// TestVPNViewResolvesTheCloudEndpointForTheCard pins the one resolution rule
// both readers share: a manual mode uses the document's host; a cloud mode
// uses the discovered name; with neither (no closure, or no name yet) the
// host is empty and the screen's card reads the honest "not yet".
func TestVPNViewResolvesTheCloudEndpointForTheCard(t *testing.T) {
	cloud := func(d *intent.Document) {
		d.VPN.WireGuard.Endpoint = intent.Endpoint{Mode: "mikrotik-cloud"}
	}
	m, _, _ := vpnManager(t, cloud, nil)
	m.cfg.CloudName = func() string { return "abc123.sn.mynetname.net" }
	if view, err := m.VPNView(context.Background()); err != nil || view.EndpointHost != "abc123.sn.mynetname.net" {
		t.Fatalf("VPNView EndpointHost = %q, %v; want the discovered name", view.EndpointHost, err)
	}

	m2, _, _ := vpnManager(t, cloud, nil)
	if view, err := m2.VPNView(context.Background()); err != nil || view.EndpointHost != "" {
		t.Fatalf("VPNView EndpointHost with no discovered name = %q, %v; want \"\"", view.EndpointHost, err)
	}

	// Manual stays document-served: the household typed that name, and no
	// cloud discovery may override it.
	m3, _, _ := vpnManager(t, nil, nil)
	m3.cfg.CloudName = func() string { return "abc123.sn.mynetname.net" }
	if view, err := m3.VPNView(context.Background()); err != nil || view.EndpointHost != "home.example.net" {
		t.Fatalf("VPNView EndpointHost for manual mode = %q, %v; want the document's home.example.net", view.EndpointHost, err)
	}
}

// TestAddPeerRefusesWhenTheSubnetIsFull is §6's allocation rule: a /30 has
// a gateway, a broadcast and one peer address, and the fixture's peer is
// already holding it.
func TestAddPeerRefusesWhenTheSubnetIsFull(t *testing.T) {
	ctx := context.Background()
	m, _, f := vpnManager(t, func(d *intent.Document) { d.VPN.WireGuard.Subnet = "10.44.0.0/30" }, nil)
	before := len(f.Calls)

	if _, err := m.AddPeer(ctx, "ajay", "Phone", true); !errors.Is(err, ErrVPNSubnetFull) {
		t.Fatalf("AddPeer on a full subnet = %v, want ErrVPNSubnetFull", err)
	}
	if wroteTo(f, before) {
		t.Errorf("a refused add wrote to the router: %v", f.Calls[before:])
	}
}

// TestRemovePeerAppliesTheRemoval removes the peer from the document and the
// router, and prunes the removed peer's status row while the remaining
// peers' rows survive (the ruling after Task 4's review).
func TestRemovePeerAppliesTheRemoval(t *testing.T) {
	ctx := context.Background()
	m, st, f := vpnManager(t, nil, nil)
	instantApply(t, m)
	now := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)
	fixture := loadDoc(t, "hap-ax3-home.yaml").VPN.WireGuard.Peers[0]
	if err := st.VPNStatus.Upsert(ctx, store.PeerStatus{
		PublicKey: fixture.PublicKey, PeerKey: fixture.Key, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	created, err := m.AddPeer(ctx, "ajay", "Phone", true)
	if err != nil {
		t.Fatal(err)
	}
	addedPub := ""
	for _, p := range currentDocOf(t, st).VPN.WireGuard.Peers {
		if p.Key == created.Key {
			addedPub = p.PublicKey
		}
	}
	if addedPub == "" {
		t.Fatal("the added peer never reached the document")
	}
	if err := st.VPNStatus.Upsert(ctx, store.PeerStatus{
		PublicKey: addedPub, PeerKey: created.Key, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	before := len(f.Calls)

	if err := m.RemovePeer(ctx, "ajay", created.Key); err != nil {
		t.Fatal(err)
	}
	sawRemove := false
	for _, c := range f.Calls[before:] {
		if strings.HasPrefix(c, "remove interface/wireguard/peers ") {
			sawRemove = true
		}
	}
	if !sawRemove {
		t.Fatalf("the Fake never received a peer remove: %v", f.Calls[before:])
	}
	peers := currentDocOf(t, st).VPN.WireGuard.Peers
	if len(peers) != 1 || peers[0].Key != fixture.Key {
		t.Fatalf("the document holds %+v, want only the fixture peer", peers)
	}
	rows, err := st.VPNStatus.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := rows[addedPub]; ok {
		t.Error("the removed peer's status row survived the removal")
	}
	if _, ok := rows[fixture.PublicKey]; !ok {
		t.Error("the remaining peer's status row was pruned with it")
	}
}

// TestRemovePeerOnAnUnknownKey refuses before anything is applied: an error
// naming the key, and no write to the router.
func TestRemovePeerOnAnUnknownKey(t *testing.T) {
	ctx := context.Background()
	m, _, f := vpnManager(t, nil, nil)
	before := len(f.Calls)

	err := m.RemovePeer(ctx, "ajay", "no-such-peer")
	if err == nil || !strings.Contains(err.Error(), "no-such-peer") {
		t.Fatalf("RemovePeer on an unknown key = %v, want an error naming the key", err)
	}
	if wroteTo(f, before) {
		t.Errorf("a refused removal wrote to the router: %v", f.Calls[before:])
	}
}

// TestRemovePeerKeepsThePeerWhenTheApplyFails is §12's removal row: a
// refused removal surfaces the error, leaves the peer in the document, and
// prunes nothing — pruning only ever follows a confirmed removal.
func TestRemovePeerKeepsThePeerWhenTheApplyFails(t *testing.T) {
	ctx := context.Background()
	var fc *failingClient
	m, st, _ := vpnManager(t, nil, func(c routeros.Client) routeros.Client {
		fc = &failingClient{Client: c, failOn: 1}
		return fc
	})
	instantApply(t, m)
	now := time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)
	fixture := loadDoc(t, "hap-ax3-home.yaml").VPN.WireGuard.Peers[0]
	if err := st.VPNStatus.Upsert(ctx, store.PeerStatus{
		PublicKey: fixture.PublicKey, PeerKey: fixture.Key, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}

	err := m.RemovePeer(ctx, "ajay", fixture.Key)
	if want := `removing peer "ajay-phone" failed: `; err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Fatalf("a refused removal = %v, want an error beginning %q", err, want)
	}
	peers := currentDocOf(t, st).VPN.WireGuard.Peers
	if len(peers) != 1 || peers[0].Key != fixture.Key {
		t.Fatalf("a failed removal changed the document: %+v", peers)
	}
	rows, err := st.VPNStatus.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := rows[fixture.PublicKey]; !ok {
		t.Fatal("a failed removal pruned the peer's status row")
	}
}

// TestAddPeerReturnsNoConfigWhenTheApplyDoesNotFinish pins the wait's bound:
// an apply that wedges must not hang the caller for ever, and the timeout
// must return no config — the safe direction, since a peer that lands late
// holds a key nobody was shown, which is the state Replace exists for.
func TestAddPeerReturnsNoConfigWhenTheApplyDoesNotFinish(t *testing.T) {
	ctx := context.Background()
	m, _, _ := vpnManager(t, nil, func(c routeros.Client) routeros.Client {
		return &slowClient{Client: c, delay: 2 * time.Second}
	})
	instantApply(t, m)
	old := applyWaitLimit
	applyWaitLimit = 50 * time.Millisecond
	t.Cleanup(func() { applyWaitLimit = old })

	created, err := m.AddPeer(ctx, "ajay", "Phone", true)
	if want := `adding peer "Phone" did not finish in 50ms; no config was shown`; err == nil || err.Error() != want {
		t.Fatalf("a wedged apply = %v, want %q", err, want)
	}
	if created != (PeerCreated{}) {
		t.Fatalf("a timed-out add returned a config: %+v", created)
	}
}

// --- The VPN view: the read side of the VPN screen (spec §8, §10, §11) ---

// viewPeer builds a peer whose publicKey is a real 32-byte value, so a
// tuned document still passes intent.Validate when vpnManager adopts it.
func viewPeer(key, name string, fill byte, addr string, allowLAN bool) intent.Peer {
	return intent.Peer{Key: key, Name: name,
		PublicKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, 32)),
		Address:   addr, AllowLAN: allowLAN, CreatedAt: "2026-08-27T00:00:00Z"}
}

// TestVPNViewReportsAPendingEnable: the view reads the working document, so
// a parked enable draft renders the full on state — while AddPeer and
// RemovePeer read the CURRENT document and refuse. The view must therefore
// say the enable is pending whenever the working document's Enabled has not
// reached the current one.
func TestVPNViewReportsAPendingEnable(t *testing.T) {
	ctx := context.Background()
	// Current: the VPN off — the router's state. Draft: on. This is the
	// window between "Turn on" and the apply.
	m, _, _ := vpnManager(t, func(d *intent.Document) { d.VPN.WireGuard.Enabled = false }, nil)
	draft := loadDoc(t, "hap-ax3-home.yaml")
	draft.VPN.WireGuard.Endpoint = intent.Endpoint{Mode: "manual", Host: "home.example.net"}
	parkDoc(t, m, draft)

	view, err := m.VPNView(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !view.Enabled || !view.EnablePending {
		t.Fatalf("view = enabled %v pending %v, want enabled WITH the enable pending", view.Enabled, view.EnablePending)
	}

	// With no draft parked, the current document is the whole truth and
	// pending is false — otherwise the screen would hide "Add a device"
	// for ever.
	if err := m.DeleteDraft(ctx); err != nil {
		t.Fatal(err)
	}
	view, err = m.VPNView(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if view.EnablePending {
		t.Fatalf("view = pending with no draft parked, want false")
	}
}

// The reverse draft — a parked DISABLE over an enabled current document — is
// not a pending enable: the current document still serves peer actions, and
// the working document's off state is what the screen turns over to. Neither
// half of the screen lies, so the flag stays false.
func TestVPNViewDoesNotCallAPendingDisableAPendingEnable(t *testing.T) {
	m, _, _ := vpnManager(t, nil, nil)
	draft := loadDoc(t, "hap-ax3-home.yaml")
	draft.VPN.WireGuard.Enabled = false
	parkDoc(t, m, draft)

	view, err := m.VPNView(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if view.EnablePending {
		t.Fatalf("view = pending for a parked disable, want false")
	}
	if view.Enabled {
		t.Fatalf("view = enabled while the working document is off, want false")
	}
}

// TestVPNViewListsThePeersFromTheDocument pins the document-first rule the
// orphan-row prune in RemovePeer rests on: the peers are the document's, in
// document order, each looked up in the status table by public key — so a
// status row whose peer is gone can never put a peer back on the screen.
func TestVPNViewListsThePeersFromTheDocument(t *testing.T) {
	ctx := context.Background()
	laptop := viewPeer("laptop", "Laptop", 1, "10.44.0.2/32", false)
	phone := viewPeer("phone", "Phone", 2, "10.44.0.3/32", true)
	m, st, _ := vpnManager(t, func(d *intent.Document) {
		d.VPN.WireGuard.Peers = []intent.Peer{laptop, phone}
	}, nil)
	// A row for a peer the document no longer holds.
	if err := st.VPNStatus.Upsert(ctx, store.PeerStatus{
		PublicKey: "pk-orphan", PeerKey: "removed", UpdatedAt: m.cfg.Now()}); err != nil {
		t.Fatal(err)
	}
	view, err := m.VPNView(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !view.Enabled || view.EndpointMode != "manual" || view.EndpointHost != "home.example.net" ||
		view.ListenPort != 13231 || view.Subnet != "10.44.0.0/24" {
		t.Errorf("view header = %+v, want the document's VPN block", view)
	}
	if len(view.Peers) != 2 {
		t.Fatalf("the view lists %d peers, want the document's 2 — an orphan status row is never a peer", len(view.Peers))
	}
	if view.Peers[0].Key != "laptop" || view.Peers[1].Key != "phone" {
		t.Errorf("peers = [%s, %s], want document order [laptop, phone]", view.Peers[0].Key, view.Peers[1].Key)
	}
	if view.Peers[0].Name != "Laptop" || view.Peers[0].Address != "10.44.0.2/32" || view.Peers[0].AllowLAN {
		t.Errorf("first peer = %+v, want the document's laptop row", view.Peers[0])
	}
	if !view.Peers[1].AllowLAN {
		t.Errorf("second peer = %+v, want AllowLAN carried from the document", view.Peers[1])
	}
}

// TestVPNViewCarriesStatusForAPeerThatHasConnected: the router's last word
// about a connected peer — the handshake instant and its traffic — reaches
// the screen.
func TestVPNViewCarriesStatusForAPeerThatHasConnected(t *testing.T) {
	ctx := context.Background()
	laptop := viewPeer("laptop", "Laptop", 1, "10.44.0.2/32", false)
	m, st, _ := vpnManager(t, func(d *intent.Document) {
		d.VPN.WireGuard.Peers = []intent.Peer{laptop}
	}, nil)
	now := m.cfg.Now()
	handshake := now.Add(-10 * time.Minute)
	if err := st.VPNStatus.Upsert(ctx, store.PeerStatus{
		PublicKey: laptop.PublicKey, PeerKey: "laptop",
		LastHandshake: handshake, RX: 1234, TX: 5678, UpdatedAt: now.Add(-2 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	view, err := m.VPNView(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p := view.Peers[0]
	if p.LastHandshake == nil || !p.LastHandshake.Equal(handshake) {
		t.Errorf("LastHandshake = %v, want %v", p.LastHandshake, handshake)
	}
	if p.RX != 1234 || p.TX != 5678 {
		t.Errorf("RX/TX = %d/%d, want the row's 1234/5678", p.RX, p.TX)
	}
	if p.StatusAge != 120 {
		t.Errorf("StatusAge = %d, want 120 — seconds since the poller last wrote", p.StatusAge)
	}
}

// TestVPNViewCarriesWhenEachPeerWasAdded: the screen gives a new device ten
// minutes to connect before it says "Never connected" (finding 37), so the
// view carries the document's CreatedAt, which AddPeer writes. A peer whose
// CreatedAt is empty or not a time (a pasted document) has none, and the
// screen reads it as it always did.
func TestVPNViewCarriesWhenEachPeerWasAdded(t *testing.T) {
	ctx := context.Background()
	laptop := viewPeer("laptop", "Laptop", 1, "10.44.0.2/32", false) // CreatedAt 2026-08-27T00:00:00Z
	pasted := viewPeer("pasted", "Pasted", 2, "10.44.0.3/32", false)
	pasted.CreatedAt = ""
	garbled := viewPeer("garbled", "Garbled", 3, "10.44.0.4/32", false)
	garbled.CreatedAt = "last Tuesday"
	m, _, _ := vpnManager(t, func(d *intent.Document) {
		d.VPN.WireGuard.Peers = []intent.Peer{laptop, pasted, garbled}
	}, nil)
	view, err := m.VPNView(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Peers) != 3 {
		t.Fatalf("the view has %d peers, want 3: a peer whose CreatedAt is not a time keeps its row", len(view.Peers))
	}
	byKey := map[string]PeerView{}
	for _, p := range view.Peers {
		byKey[p.Key] = p
	}
	want := time.Date(2026, 8, 27, 0, 0, 0, 0, time.UTC)
	if p := byKey["laptop"]; p.CreatedAt == nil || !p.CreatedAt.Equal(want) {
		t.Errorf("laptop CreatedAt = %v, want %v", p.CreatedAt, want)
	}
	for _, key := range []string{"pasted", "garbled"} {
		if p := byKey[key]; p.CreatedAt != nil {
			t.Errorf("%s CreatedAt = %v, want absent: the document's value is not a time", key, *p.CreatedAt)
		}
	}
}

// TestVPNViewLeavesLastHandshakeAbsentForAPeerThatNeverConnected pins both
// ways of meaning "never": no status row at all (StatusAge -1, the poller
// has never spoken about this peer), and a row whose handshake is the
// column's 0 (the poller wrote, the router said never).
func TestVPNViewLeavesLastHandshakeAbsentForAPeerThatNeverConnected(t *testing.T) {
	ctx := context.Background()
	phone := viewPeer("phone", "Phone", 2, "10.44.0.3/32", false)
	tablet := viewPeer("tablet", "Tablet", 3, "10.44.0.4/32", false)
	m, st, _ := vpnManager(t, func(d *intent.Document) {
		d.VPN.WireGuard.Peers = []intent.Peer{phone, tablet}
	}, nil)
	// The tablet's row exists, and the router's answer was "never".
	if err := st.VPNStatus.Upsert(ctx, store.PeerStatus{
		PublicKey: tablet.PublicKey, PeerKey: "tablet", UpdatedAt: m.cfg.Now().Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	view, err := m.VPNView(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string]PeerView{}
	for _, p := range view.Peers {
		byKey[p.Key] = p
	}
	if p := byKey["phone"]; p.LastHandshake != nil || p.StatusAge != -1 {
		t.Errorf("peer with no status row = %+v, want LastHandshake nil and StatusAge -1", p)
	}
	if p := byKey["tablet"]; p.LastHandshake != nil {
		t.Errorf("peer whose row says never = %+v, want LastHandshake nil", p)
	}
	if p := byKey["tablet"]; p.StatusAge != 60 {
		t.Errorf("StatusAge = %d, want 60 — the row exists, only the handshake is never", p.StatusAge)
	}
}

// TestVPNViewClampsAClockSkewedStatusAgeToZero: the poller's write and the
// view's read can straddle a second or two of clock skew, and a negative age
// would collide with -1, the reserved "no status row" value — a peer that
// has status must never read as one that has none.
func TestVPNViewClampsAClockSkewedStatusAgeToZero(t *testing.T) {
	ctx := context.Background()
	laptop := viewPeer("laptop", "Laptop", 1, "10.44.0.2/32", false)
	m, st, _ := vpnManager(t, func(d *intent.Document) {
		d.VPN.WireGuard.Peers = []intent.Peer{laptop}
	}, nil)
	if err := st.VPNStatus.Upsert(ctx, store.PeerStatus{
		PublicKey: laptop.PublicKey, PeerKey: "laptop",
		UpdatedAt: m.cfg.Now().Add(5 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	view, err := m.VPNView(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if age := view.Peers[0].StatusAge; age != 0 {
		t.Errorf("StatusAge = %d, want 0 — a skewed row is a fresh one, never -1 (which means no status row)", age)
	}
}

// TestVPNViewPrefersTheLiveWANAddress pins the live leg of the NAT verdict
// through the real read path: the engine's last observed address
// (ManagerConfig.WANAddress) outranks the document's configured one. A
// household whose document says static-and-public but whose actual address
// is carrier NAT must see the warning, not the reassurance. (Task 8 could
// only pin this precedence by calling the verdict directly; the WANAddress
// closure is the seam it lacked, so the coverage moved here and the direct
// test went away with it.)
func TestVPNViewPrefersTheLiveWANAddress(t *testing.T) {
	m, _, _ := vpnManager(t, func(d *intent.Document) {
		d.WAN.Type = "static"
		d.WAN.Static = &intent.StaticWAN{Address: "203.0.113.9/24", Gateway: "203.0.113.1"}
	}, nil)
	m.cfg.WANAddress = func() string { return "100.64.0.5/24" }
	view, err := m.VPNView(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if view.NATKind != "carrier" || view.WANAddress != "100.64.0.5" || !view.CarrierNATKnown {
		t.Errorf("NATKind, WANAddress, CarrierNATKnown = %q, %q, %v, want \"carrier\", \"100.64.0.5\", true — the live 100.64.0.5/24 wins over the document's public static address", view.NATKind, view.WANAddress, view.CarrierNATKnown)
	}
}

// TestVPNViewNamesAPrivateWANAddress is O6 of the launch-safety spec on the
// read path: a WAN address in RFC 1918 is another router or modem in front of
// this one, not carrier NAT, and the view carries the address, without its
// prefix, for the private message to name. 10.73.31.114/24 is the bench
// router's WAN behind the home router (bench 2026-09-27).
func TestVPNViewNamesAPrivateWANAddress(t *testing.T) {
	m, _, _ := vpnManager(t, nil, nil)
	m.cfg.WANAddress = func() string { return "10.73.31.114/24" }
	view, err := m.VPNView(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if view.NATKind != "private" || view.WANAddress != "10.73.31.114" || !view.CarrierNATKnown {
		t.Errorf("NATKind, WANAddress, CarrierNATKnown = %q, %q, %v, want \"private\", \"10.73.31.114\", true", view.NATKind, view.WANAddress, view.CarrierNATKnown)
	}
}

// TestVPNViewFallsBackFromAnEmptyLiveAddress: a wired closure that has
// nothing to report yet — the engine has not polled, or the WAN client is
// addressless — is no live answer, and the document's configured address
// still decides.
func TestVPNViewFallsBackFromAnEmptyLiveAddress(t *testing.T) {
	m, _, _ := vpnManager(t, func(d *intent.Document) {
		d.WAN.Type = "static"
		d.WAN.Static = &intent.StaticWAN{Address: "100.64.0.5/24", Gateway: "100.64.0.1"}
	}, nil)
	m.cfg.WANAddress = func() string { return "" }
	view, err := m.VPNView(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if view.NATKind != "carrier" || view.WANAddress != "100.64.0.5" || !view.CarrierNATKnown {
		t.Errorf("NATKind, WANAddress, CarrierNATKnown = %q, %q, %v, want \"carrier\", \"100.64.0.5\", true — an empty live address falls back to the configured 100.64.0.5/24", view.NATKind, view.WANAddress, view.CarrierNATKnown)
	}
}

// TestVPNViewSkipsAnUnparseableLiveAddress: a live value that will not parse
// as an address is skipped, never classified and never an error — and with
// no configured address behind it, the verdict stays empty and unknown.
func TestVPNViewSkipsAnUnparseableLiveAddress(t *testing.T) {
	m, _, _ := vpnManager(t, nil, nil)
	m.cfg.WANAddress = func() string { return "not-an-address" }
	view, err := m.VPNView(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if view.NATKind != "" || view.WANAddress != "" || view.CarrierNATKnown {
		t.Errorf("NATKind, WANAddress, CarrierNATKnown = %q, %q, %v, want \"\", \"\", false — an unparseable address is no verdict at all", view.NATKind, view.WANAddress, view.CarrierNATKnown)
	}
}

// TestVPNViewFallsBackToTheConfiguredWANAddress: with no live observation,
// the document's static WAN address answers the NAT question — and the read
// path still makes no router call of its own.
func TestVPNViewFallsBackToTheConfiguredWANAddress(t *testing.T) {
	m, _, f := vpnManager(t, func(d *intent.Document) {
		d.WAN.Type = "static"
		d.WAN.Static = &intent.StaticWAN{Address: "100.64.0.5/24", Gateway: "100.64.0.1"}
	}, nil)
	calls := len(f.Calls)
	view, err := m.VPNView(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Calls) != calls {
		t.Fatalf("VPNView made %d router calls, want none — the view reads the document and the status table only", len(f.Calls)-calls)
	}
	if view.NATKind != "carrier" || view.WANAddress != "100.64.0.5" || !view.CarrierNATKnown {
		t.Errorf("NATKind, WANAddress, CarrierNATKnown = %q, %q, %v, want \"carrier\", \"100.64.0.5\", true — the configured 100.64.0.5/24 is carrier NAT", view.NATKind, view.WANAddress, view.CarrierNATKnown)
	}
}

// TestVPNViewReportsNoCarrierNATVerdictWhenTheAddressIsUnknown: the
// fixture's WAN is dhcp, there is no live observation, and the document
// carries no address — no kind, no address, and not known, because "we do
// not know" must never render as the reassuring "you are fine".
func TestVPNViewReportsNoCarrierNATVerdictWhenTheAddressIsUnknown(t *testing.T) {
	m, _, _ := vpnManager(t, nil, nil)
	view, err := m.VPNView(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if view.NATKind != "" || view.WANAddress != "" || view.CarrierNATKnown {
		t.Errorf("NATKind, WANAddress, CarrierNATKnown = %q, %q, %v, want \"\", \"\", false for an unknown address", view.NATKind, view.WANAddress, view.CarrierNATKnown)
	}
}

// TestVPNViewOnAStatusReadFailureStillReturnsTheDocument is §12's rule on
// the read side: one unreadable table must not blank the screen. The peers
// stay listed as never connected, and the failure is logged.
func TestVPNViewOnAStatusReadFailureStillReturnsTheDocument(t *testing.T) {
	ctx := context.Background()
	laptop := viewPeer("laptop", "Laptop", 1, "10.44.0.2/32", false)
	doc := loadDoc(t, "hap-ax3-home.yaml")
	doc.VPN.WireGuard.Peers = []intent.Peer{laptop}
	// The manager is built by hand rather than through vpnManager so the
	// test knows the store's directory: the status table is dropped from
	// the store's own file, leaving the document reads untouched.
	dir := t.TempDir()
	st, err := store.Open(ctx, dir, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Settings.SetSecret(ctx, "router.password", "aw-test-password"); err != nil {
		t.Fatal(err)
	}
	m := NewManager(ManagerConfig{
		Store:  st,
		Client: func() (routeros.Client, error) { return routeros.NewFake(), nil },
		Now:    func() time.Time { return time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC) },
	})
	// The document parked as the draft: VPNView's working-document read.
	parkDoc(t, m, doc)
	seed, err := sql.Open("sqlite", filepath.Join(dir, "amberwall.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer seed.Close()
	if _, err := seed.Exec("DROP TABLE vpn_peer_status"); err != nil {
		t.Fatal(err)
	}
	buf := captureSlog(t)
	view, err := m.VPNView(context.Background())
	if err != nil {
		t.Fatalf("a status read failure must not fail the view: %v", err)
	}
	if len(view.Peers) != 1 || view.Peers[0].Key != "laptop" {
		t.Fatalf("peers = %+v, want the document's laptop still listed", view.Peers)
	}
	if view.Peers[0].StatusAge != -1 || view.Peers[0].LastHandshake != nil {
		t.Errorf("peer = %+v, want StatusAge -1 and LastHandshake nil", view.Peers[0])
	}
	if !strings.Contains(buf.String(), "level=WARN") {
		t.Errorf("log = %q, want a warning about the unreadable status table", buf.String())
	}
}

// TestVPNViewShowsTheEnableAsWaitingWhenTheCurrentDocumentCannotBeRead is M5c
// spec §5.3's A9. With an enable parked, the view reads the draft, and it
// needs the CURRENT document only for the pending flag. When that read fails,
// the flag fails toward "waiting to apply", and the screen offers nothing.
// The other answer offered "Add a device", and every add reads the same
// current document, so every add would refuse.
func TestVPNViewShowsTheEnableAsWaitingWhenTheCurrentDocumentCannotBeRead(t *testing.T) {
	ctx := context.Background()
	m, st, _ := vpnManager(t, func(d *intent.Document) { d.VPN.WireGuard.Enabled = false }, nil)
	draft := loadDoc(t, "hap-ax3-home.yaml")
	draft.VPN.WireGuard.Endpoint = intent.Endpoint{Mode: "manual", Host: "home.example.net"}
	parkDoc(t, m, draft)
	broken, err := st.Versions.Create(ctx, store.NewVersion{At: m.cfg.Now(), User: "ajay",
		Source: "vpn", State: "applied", Intent: []byte("key: [unterminated"), Rendered: []byte("{}")})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Versions.SetCurrent(ctx, broken.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddPeer(ctx, "ajay", "Phone", true); err == nil {
		t.Fatal("AddPeer succeeded over a current document that cannot be read, so this test no longer tests A9")
	}

	view, err := m.VPNView(ctx)
	if err != nil {
		t.Fatalf("a current document that cannot be read must not take the screen down: %v", err)
	}
	if !view.Enabled || !view.EnablePending {
		t.Fatalf("view = enabled %v pending %v, want enabled with the enable shown as still waiting", view.Enabled, view.EnablePending)
	}
}

// slowRemoves answers every remove late: slowClient's twin for a removal,
// whose apply adds nothing.
type slowRemoves struct {
	routeros.Client
	delay time.Duration
}

func (c *slowRemoves) Remove(ctx context.Context, path, id string) error {
	select {
	case <-time.After(c.delay):
		return c.Client.Remove(ctx, path, id)
	case <-ctx.Done():
		return ctx.Err()
	}
}

// TestRemovePeerKeepsTheStatusRowWhenTheApplyDoesNotFinish is the removal's
// half of the bound on the wait AddPeer and RemovePeer share (M5c spec §5.3,
// A3): a wedged apply does not hang the caller, the refusal says the removal
// did not finish, and nothing is pruned on an outcome nobody confirmed.
func TestRemovePeerKeepsTheStatusRowWhenTheApplyDoesNotFinish(t *testing.T) {
	ctx := context.Background()
	m, st, _ := vpnManager(t, nil, func(c routeros.Client) routeros.Client {
		return &slowRemoves{Client: c, delay: 2 * time.Second}
	})
	instantApply(t, m)
	old := applyWaitLimit
	applyWaitLimit = 50 * time.Millisecond
	t.Cleanup(func() { applyWaitLimit = old })
	fixture := loadDoc(t, "hap-ax3-home.yaml").VPN.WireGuard.Peers[0]
	if err := st.VPNStatus.Upsert(ctx, store.PeerStatus{PublicKey: fixture.PublicKey, PeerKey: fixture.Key,
		UpdatedAt: time.Date(2026, 9, 3, 12, 0, 0, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}

	err := m.RemovePeer(ctx, "ajay", fixture.Key)
	if want := `removing peer "ajay-phone" did not finish in 50ms`; err == nil || err.Error() != want {
		t.Fatalf("a wedged removal = %v, want %q", err, want)
	}
	rows, err := st.VPNStatus.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := rows[fixture.PublicKey]; !ok {
		t.Fatal("a removal nobody confirmed pruned the peer's status row")
	}
}
