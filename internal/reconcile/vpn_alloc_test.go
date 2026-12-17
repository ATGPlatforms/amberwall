package reconcile

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ATGPlatforms/amberwall/internal/intent"
)

func TestNextPeerAddress(t *testing.T) {
	peer := func(name, addr string) intent.Peer { return intent.Peer{Name: name, Address: addr} }

	// Every host from .2 through .254 — the /24 minus network, gateway and
	// broadcast — handed out, leaving nothing free.
	full := make([]intent.Peer, 0, 253)
	for i := 2; i <= 254; i++ {
		full = append(full, peer(fmt.Sprintf("p%d", i), fmt.Sprintf("10.44.0.%d/32", i)))
	}

	tests := []struct {
		name    string
		subnet  string
		peers   []intent.Peer
		want    string
		wantErr string // non-empty: the error must contain it
	}{
		{"gateway is never allocated", "10.44.0.0/24", nil, "10.44.0.2/32", ""},
		{"simple case", "10.44.0.0/24", []intent.Peer{peer("a", "10.44.0.2/32")}, "10.44.0.3/32", ""},
		{"holes are filled lowest-first", "10.44.0.0/24", []intent.Peer{peer("a", "10.44.0.3/32")}, "10.44.0.2/32", ""},
		{"contiguous", "10.44.0.0/24", []intent.Peer{peer("a", "10.44.0.2/32"), peer("b", "10.44.0.3/32"), peer("c", "10.44.0.4/32")}, "10.44.0.5/32", ""},
		{"full subnet is an error", "10.44.0.0/24", full, "", "10.44.0.0/24"},
		{"malformed peer address is an error", "10.44.0.0/24", []intent.Peer{peer("a", "not-an-address")}, "", "not-an-address"},
		{"non-IPv4 subnet is an error", "fd00::/64", nil, "", "not an IPv4 prefix"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := nextPeerAddress(tt.subnet, tt.peers)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("nextPeerAddress(%s) err = %v, want it to contain %q", tt.subnet, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("nextPeerAddress(%s) err = %v", tt.subnet, err)
			}
			if got != tt.want {
				t.Fatalf("nextPeerAddress(%s) = %s, want %s", tt.subnet, got, tt.want)
			}
		})
	}
}
