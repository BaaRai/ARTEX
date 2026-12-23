package knowledge

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
)

// CurveFeatures are discrete attributes taken from authoritative CVSS/CWE and
// service classification data. Unknown dimensions must not be guessed: callers
// should omit an index until the required attributes are known.
type CurveFeatures struct {
	CWEClass     uint16
	AttackVector uint8 // 0..4 in CVSS order: network, adjacent, local, physical, unknown
	AuthRequired bool
	PortClass    uint8 // 0..15 stable ARTEX service families
}

const (
	PortUnknown uint8 = iota
	PortWeb
	PortRemoteAdmin
	PortDatabase
	PortMail
	PortFileTransfer
	PortDirectory
	PortRPC
	PortMessageQueue
	PortDevOps
	PortVPN
	PortDNS
	PortMonitoring
	PortIndustrial
	PortOther
	PortReserved
)

func HilbertSQLKey(index uint64) int64 { return int64(index ^ (uint64(1) << 63)) }

// HilbertIndex4 maps the four 16-bit feature axes into one 64-bit Hilbert key.
// Numeric ranges are candidate windows; every candidate still needs exact
// feature checks because a Hilbert curve preserves locality imperfectly.
func HilbertIndex4(f CurveFeatures) (uint64, error) {
	if f.AttackVector > 4 || f.PortClass > 15 {
		return 0, errors.New("knowledge curve feature is out of range")
	}
	axes := [4]uint32{uint32(f.CWEClass), uint32(f.AttackVector), 0, uint32(f.PortClass)}
	if f.AuthRequired {
		axes[2] = 1
	}
	// Skilling's axes-to-transpose transform, with 16 bits per axis.
	const bits = 16
	for q := uint32(1 << (bits - 1)); q > 1; q >>= 1 {
		p := q - 1
		for i := 3; i >= 0; i-- {
			if axes[i]&q != 0 {
				axes[0] ^= p
			} else {
				t := (axes[0] ^ axes[i]) & p
				axes[0] ^= t
				axes[i] ^= t
			}
		}
	}
	for i := 1; i < 4; i++ {
		axes[i] ^= axes[i-1]
	}
	var t uint32
	for q := uint32(1 << (bits - 1)); q > 1; q >>= 1 {
		if axes[3]&q != 0 {
			t ^= q - 1
		}
	}
	for i := 0; i < 4; i++ {
		axes[i] ^= t
	}
	var index uint64
	for bit := bits - 1; bit >= 0; bit-- {
		for axis := 0; axis < 4; axis++ {
			index = (index << 1) | uint64((axes[axis]>>bit)&1)
		}
	}
	return index, nil
}

func HilbertWindow(center uint64, radius uint64) (uint64, uint64) {
	lo := uint64(0)
	if center > radius {
		lo = center - radius
	}
	hi := uint64(math.MaxUint64)
	if math.MaxUint64-center > radius {
		hi = center + radius
	}
	return lo, hi
}

// PoincareCoordinates encodes a known ancestor-to-node path as a deterministic
// point inside the unit ball. Each path depth contributes a bounded radial
// component, so records sharing taxonomy ancestors remain close. It is a
// structural coordinate system, not a learned semantic embedding.
func PoincareCoordinates(path []uint32, dimensions int) ([]float32, error) {
	if dimensions < 8 || dimensions > 16 || dimensions%2 != 0 || len(path) == 0 || len(path) > dimensions/2 {
		return nil, errors.New("invalid Poincare path or dimension")
	}
	out := make([]float32, dimensions)
	for depth, id := range path {
		var input [8]byte
		binary.BigEndian.PutUint32(input[:4], id)
		binary.BigEndian.PutUint32(input[4:], uint32(depth))
		h := sha256.Sum256(input[:])
		angle := float64(binary.BigEndian.Uint64(h[:8])) / float64(math.MaxUint64) * 2 * math.Pi
		radius := 0.72 * math.Pow(0.4, float64(depth))
		out[depth*2] = float32(radius * math.Cos(angle))
		out[depth*2+1] = float32(radius * math.Sin(angle))
	}
	return out, nil
}

func PoincareDistance(a, b []float32) (float64, error) {
	if len(a) == 0 || len(a) != len(b) {
		return 0, errors.New("Poincare vectors must have matching nonzero dimensions")
	}
	var delta, na, nb float64
	for i := range a {
		x, y := float64(a[i]), float64(b[i])
		delta += (x - y) * (x - y)
		na += x * x
		nb += y * y
	}
	if na >= 1 || nb >= 1 {
		return 0, errors.New("Poincare vectors must lie inside the unit ball")
	}
	arg := 1 + 2*delta/((1-na)*(1-nb))
	return math.Acosh(arg), nil
}
