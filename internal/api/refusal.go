package api

import (
	"errors"
	"net/http"

	"github.com/ATGPlatforms/amberwall/internal/intent"
	"github.com/ATGPlatforms/amberwall/internal/render"
)

// The sentences every refusing route shares (spec §2.4).
const (
	// nothingNewToSave is every save that would leave the settings exactly
	// as they are, whichever route it came in by (A7).
	nothingNewToSave = "There's nothing new to save."
	// cannotRender leads every refusal of settings Render cannot turn into
	// a configuration (N1).
	cannotRender = "Amberwall can't turn these settings into a configuration for the router."
	// reservedText finishes that sentence when a setting holds the text
	// Amberwall keeps for its own use (render.NotSet) where no way to clear
	// the property is proven.
	reservedText = "One of them holds text Amberwall keeps for its own use."
	// openWifiText finishes it when the configuration would put a Wi-Fi
	// network on the air with no password (render.ErrOpenWifi).
	openWifiText = "A Wi-Fi network would be on the air with no password, so anyone nearby could join it."
)

// problemView is one problem as the API answers it: the field it is about,
// named by the keys on the way to it, and the household sentence. The rule's
// id and the offending value stay on the server.
type problemView struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

// refusalView is a refusal's body (openapi.json's Refusal): the first
// sentence, for screens that show one line, and every problem, for forms
// that place each one. A refusal with no problem to place is its sentence
// alone, exactly as writeErr answers it.
type refusalView struct {
	Error    string        `json:"error"`
	Problems []problemView `json:"problems,omitempty"`
}

func problemViews(problems []intent.Problem) []problemView {
	out := make([]problemView, len(problems))
	for i, p := range problems {
		out[i] = problemView{Path: p.Path, Message: p.Message}
	}
	return out
}

// writeRefusal answers a refused write 400. Settings that break the rules (an
// *intent.Refusal anywhere in err's chain) answer their first sentence and
// every problem; any other refusal answers words, the caller's own plain
// sentence for it.
func writeRefusal(w http.ResponseWriter, err error, words string) {
	var ref *intent.Refusal
	if errors.As(err, &ref) && len(ref.Problems) > 0 {
		writeJSON(w, http.StatusBadRequest, refusalView{Error: ref.Problems[0].Message, Problems: problemViews(ref.Problems)})
		return
	}
	writeErr(w, http.StatusBadRequest, words)
}

// writeUnrenderable answers Render's refusal 409: the settings are what is
// wrong, not the router, so it is never the 502 an unmapped error gets (N1).
func writeUnrenderable(w http.ResponseWriter, u *render.UnrenderableError) {
	if len(u.Problems) > 0 {
		writeJSON(w, http.StatusConflict, refusalView{Error: cannotRender + " " + u.Problems[0].Message, Problems: problemViews(u.Problems)})
		return
	}
	if errors.Is(u.Err, render.ErrOpenWifi) {
		writeErr(w, http.StatusConflict, cannotRender+" "+openWifiText)
		return
	}
	writeErr(w, http.StatusConflict, cannotRender+" "+reservedText)
}
