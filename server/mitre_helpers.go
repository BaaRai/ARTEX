package server

import (
	"net/http"
	"strconv"
)

func qrtPathID(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

func qrtRequestTask(r *http.Request) int64 {
	if raw := r.URL.Query().Get("task"); raw != "" {
		id, _ := strconv.ParseInt(raw, 10, 64)
		return id
	}
	return 0
}
