package uiserver

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/webdecoy/botrange/internal/sitecheck"
)

func (v *viewer) botCheck(w http.ResponseWriter, r *http.Request) {
	var input struct {
		URL string `json:"url"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	if d.Decode(&input) != nil || d.Decode(new(any)) != io.EOF {
		http.Error(w, "Enter a site URL.", http.StatusBadRequest)
		return
	}
	target, err := sitecheck.NormalizeTarget(input.URL)
	if err != nil {
		http.Error(w, "Enter an HTTP or HTTPS site address without credentials.", http.StatusBadRequest)
		return
	}
	if !v.checking.CompareAndSwap(false, true) {
		http.Error(w, "A bot check is already running.", http.StatusConflict)
		return
	}
	defer v.checking.Store(false)
	// A default check can visit three pages, which can outlast the viewer's normal write timeout.
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	deadline, _ := ctx.Deadline()
	http.NewResponseController(w).SetWriteDeadline(deadline.Add(5 * time.Second))
	var report bytes.Buffer
	err = v.runBotCheck(ctx, target.String(), &report)
	if ctx.Err() == context.DeadlineExceeded {
		http.Error(w, "The bot check timed out.", http.StatusGatewayTimeout)
		return
	}
	if err != nil {
		http.Error(w, "The bot check could not finish.", http.StatusInternalServerError)
		return
	}
	w.Write(report.Bytes())
}
