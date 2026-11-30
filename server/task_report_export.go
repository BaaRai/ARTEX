package server

import (
	"errors"
	"net/http"
	"time"
)

// Stubs of the report export: the handler answers 501 until the implementation lands.

var (
	reportExportMaxBytes int64         = 2 << 30
	reportExportDeadline time.Duration = 10 * time.Minute
	reportSortChunkBytes               = 32 << 20
	reportExportHook     func(point string) error
	reportExportObserver func(reportBuildStats)
)

type reportBuildStats struct {
	SortChunks   int
	Findings     int
	ActivityRows int
	Bytes        int64
}

func (s *Server) taskReportExport(w http.ResponseWriter, r *http.Request) {
	writeErr(w, http.StatusNotImplemented, "not implemented")
}

type extSorter struct{}

func newExtSorter(dir string, chunkBytes int) *extSorter { return &extSorter{} }

func (x *extSorter) add(k1, k2 int64, part byte, data []byte) error {
	return errors.New("not implemented")
}

func (x *extSorter) each(fn func(k1, k2 int64, part byte, data []byte) error) error {
	return errors.New("not implemented")
}

func (x *extSorter) chunkCount() int { return 0 }

func (x *extSorter) close() error { return nil }
