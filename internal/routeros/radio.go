package routeros

import (
	"context"
	"errors"
)

// ReadRadio asks one radio for its own state, with /interface/wifi/monitor
// once: "running", "cac" while it listens for radar on a DFS channel, or
// "failed", with .about saying why ("no available channels"). An answer with
// no state is an error, like no answer at all. The after-change check and
// the radio poller both read radios with it.
func ReadRadio(ctx context.Context, c Client, name string) (state, about string, err error) {
	rows, err := c.Command(ctx, "interface/wifi/monitor", map[string]string{"numbers": name, "once": ""})
	if err != nil {
		return "", "", err
	}
	if len(rows) == 0 || rows[0]["state"] == "" {
		return "", "", errors.New("the radio did not say what state it is in")
	}
	return rows[0]["state"], rows[0][".about"], nil
}
