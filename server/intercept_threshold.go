package server

import (
	"strconv"
	"strings"
)

// applyInterceptRiskThreshold pushes the stored approval floor into the
// interceptor. Called on boot and on a settings change; an unreadable or
// out-of-range value keeps the current threshold. 0 is in range and means
// "off": an unmatched call keeps today's behavior (judge, then allow).
func (s *Server) applyInterceptRiskThreshold() {
	if s.m == nil || s.m.pg == nil || s.m.interceptor == nil {
		return
	}
	raw, ok, err := s.m.pg.GetSetting(settingInterceptRiskThreshold)
	if err != nil || !ok {
		return
	}
	if v, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && v >= 0 && v <= 100 {
		s.m.interceptor.SetRiskThreshold(v)
	}
}

// interceptRiskThreshold reports the stored floor for the settings API
// (0 = off).
func (s *Server) interceptRiskThreshold() int {
	if s.m == nil || s.m.pg == nil {
		return 0
	}
	raw, ok, err := s.m.pg.GetSetting(settingInterceptRiskThreshold)
	if err != nil || !ok {
		return 0
	}
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || v < 0 || v > 100 {
		return 0
	}
	return v
}
