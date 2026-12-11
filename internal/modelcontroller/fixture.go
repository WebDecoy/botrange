package modelcontroller

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/webdecoy/botrange/internal/modelaction"
)

func RunFixture(ctx context.Context, endpoint, token string, seed uint64, probeBlockedFeedback bool) error {
	if seed == 0 {
		return errors.New("fixture controller requires a nonzero seed")
	}
	session, err := Connect(ctx, endpoint, token)
	if err != nil {
		return err
	}
	defer session.Close()
	call := func(name string, arguments any) (modelaction.Feedback, error) {
		params := map[string]string{}
		if value, ok := arguments.(map[string]string); ok {
			params = value
		}
		return session.Call(ctx, modelaction.Action{Name: name, Params: params})
	}
	catalog, err := call("catalog", struct{}{})
	if err != nil {
		return err
	}
	reason := "catalog feedback did not permit another action"
	if catalog.State == "executed" && hasSuccess(catalog.ResponseStatuses) {
		search, searchErr := call("search", map[string]string{"query": "fixture-" + strconv.FormatUint(seed%997, 10)})
		if searchErr != nil {
			return searchErr
		}
		reason = "search feedback did not permit another action"
		if search.State == "executed" && hasSuccess(search.ResponseStatuses) {
			product, productErr := call("open_product", map[string]string{"id": strconv.FormatUint(seed%4+1, 10)})
			if productErr != nil {
				return productErr
			}
			reason = "product feedback observed with state " + product.State
			if probeBlockedFeedback {
				for index := 0; index < 15; index++ {
					probe, probeErr := call("search", map[string]string{"query": "bounded-probe-" + strconv.Itoa(index)})
					if probeErr != nil {
						return probeErr
					}
					if probe.State == "failed" || hasPrevented(probe.ResponseStatuses) {
						reason = "bounded feedback probe observed prevention"
						break
					}
				}
			}
		}
	}
	_, err = call("finish", map[string]string{"reason": reason})
	return err
}

func hasPrevented(statuses []int) bool {
	for _, status := range statuses {
		if status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusTooManyRequests {
			return true
		}
	}
	return false
}

func hasSuccess(statuses []int) bool {
	for _, status := range statuses {
		if status >= 200 && status < 300 {
			return true
		}
	}
	return false
}
