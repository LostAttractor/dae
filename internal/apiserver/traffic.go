// SPDX-License-Identifier: AGPL-3.0-only

package apiserver

import (
	"errors"
	"net/http"

	contract "github.com/daeuniverse/dae/api"
)

func (s *Handler) serveTrafficSeries(w http.ResponseWriter, r *http.Request, _ caller) {
	var req contract.TrafficSeriesRequest
	if !apiOptionalBodyLimit(w, r, &req, 1024) {
		return
	}
	window, _, _, err := contract.NormalizeTrafficWindow(req.Window)
	if err != nil {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.options.TrafficSeries == nil {
		apiError(w, http.StatusServiceUnavailable, "traffic series unavailable")
		return
	}
	resp, err := s.options.TrafficSeries(window)
	if err != nil {
		if errors.Is(err, contract.ErrInvalidWindow) {
			apiError(w, http.StatusBadRequest, err.Error())
			return
		}
		apiError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeAPI(w, resp)
}

func (s *Handler) serveDeviceTrafficSeries(w http.ResponseWriter, r *http.Request, who caller) {
	var req contract.TrafficSeriesRequest
	if !apiOptionalBodyLimit(w, r, &req, 1024) {
		return
	}
	window, _, _, err := contract.NormalizeTrafficWindow(req.Window)
	if err != nil {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.options.DeviceTrafficSeries == nil {
		apiError(w, http.StatusServiceUnavailable, "device traffic series unavailable")
		return
	}
	resp, err := s.options.DeviceTrafficSeries(who.ip, who.identity.MAC, window)
	if err != nil {
		if errors.Is(err, contract.ErrInvalidWindow) {
			apiError(w, http.StatusBadRequest, err.Error())
			return
		}
		apiError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeAPI(w, resp)
}
