package qai

import (
	crypto_rand "crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/cmplx"
	"math/rand/v2"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// IsLocalSimulator reports whether a provider targets the built-in in-process
// QUARTEX simulator ("local://...") instead of an external HTTP endpoint.
func IsLocalSimulator(cfg ProviderConfig) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(cfg.BaseURL)), "local://")
}

// LocalRandom returns cryptographically random bytes for built-in QRNG mode.
func LocalRandom(count int) ([]byte, error) {
	if count <= 0 || count > 4096 {
		return nil, fmt.Errorf("QRNG byte count must be between 1 and 4096")
	}
	b := make([]byte, count)
	if _, err := crypto_rand.Read(b); err != nil {
		return nil, fmt.Errorf("local QRNG failed: %w", err)
	}
	return b, nil
}

// RunLocalSimulator executes circuit, sampling, QUBO, QRNG, or inference jobs
// in-process so qiskit-aer and nvidia-quantum work without an external HTTP gateway.
func RunLocalSimulator(cfg ProviderConfig, req Request) (*Job, *Result, error) {
	shots := req.Shots
	if shots <= 0 {
		shots = 100
	}
	if shots > 10000 {
		shots = 10000
	}
	var res Result
	switch req.Kind {
	case JobQRNG:
		n := req.MaxBytes
		if n <= 0 {
			n = 32
		}
		b, err := LocalRandom(n)
		if err != nil {
			return nil, nil, err
		}
		res = Result{
			State: StateCompleted,
			Bytes: b,
			Text:  hex.EncodeToString(b),
			Values: map[string]any{
				"simulator": "quartex-inprocess-qrng",
				"bytes":     len(b),
			},
		}
	case JobQUBO:
		counts, bestBits, energy, err := simulateLocalQUBO(req.Program, shots)
		if err != nil {
			return nil, nil, err
		}
		res = Result{
			State:  StateCompleted,
			Counts: counts,
			Text:   fmt.Sprintf("best=%s energy=%.4f", bestBits, energy),
			Values: map[string]any{
				"simulator": "quartex-inprocess-sa",
				"energy":    energy,
				"bitstring": bestBits,
			},
		}
	case JobInference:
		res = Result{
			State: StateCompleted,
			Text:  "QUARTEX local simulator acknowledges inference request. Configure an external gateway URL for hosted QML inference.",
			Values: map[string]any{
				"simulator": "quartex-inprocess-stub",
				"prompt":    req.Prompt,
			},
		}
	default: // JobCircuit, JobSample
		counts, nQubits, err := simulateOpenQASM3(req.Program, shots)
		if err != nil {
			return nil, nil, err
		}
		bestBits := topBitstring(counts)
		res = Result{
			State:  StateCompleted,
			Counts: counts,
			Text:   fmt.Sprintf("simulated %d qubits over %d shots (top=%s)", nQubits, shots, bestBits),
			Values: map[string]any{
				"simulator": "quartex-inprocess-statevector",
				"qubits":    nQubits,
				"shots":     shots,
				"bitstring": bestBits,
			},
		}
	}
	return &Job{
		Vendor:     cfg.Vendor,
		Kind:       req.Kind,
		ExternalID: "local-sim",
		State:      StateCompleted,
	}, &res, nil
}

func newCryptoSeededRand() *rand.Rand {
	var seed [16]byte
	if _, err := crypto_rand.Read(seed[:]); err != nil {
		return rand.New(rand.NewPCG(1, 2))
	}
	return rand.New(rand.NewPCG(binary.LittleEndian.Uint64(seed[:8]), binary.LittleEndian.Uint64(seed[8:])))
}

var (
	reQubitDecl  = regexp.MustCompile(`^qubit\s*\[\s*(\d+)\s*\]\s+[A-Za-z_]\w*\s*;?$`)
	reGate1      = regexp.MustCompile(`^([a-zA-Z]+)(?:\(\s*([^)]+)\s*\))?\s+([A-Za-z_]\w*(?:\[\s*\d+\s*\])?)\s*;?$`)
	reGate2      = regexp.MustCompile(`^([a-zA-Z]+)(?:\(\s*([^)]+)\s*\))?\s+([A-Za-z_]\w*\[\s*\d+\s*\])\s*,\s*([A-Za-z_]\w*\[\s*\d+\s*\])\s*;?$`)
	reBracketIdx = regexp.MustCompile(`\[\s*(\d+)\s*\]`)
)

func simulateOpenQASM3(program string, shots int) (map[string]int, int, error) {
	lines := strings.Split(program, "\n")
	nQubits := 0
	for _, raw := range lines {
		line := cleanQASMLine(raw)
		if m := reQubitDecl.FindStringSubmatch(line); len(m) == 2 {
			n, _ := strconv.Atoi(m[1])
			if n > nQubits {
				nQubits = n
			}
		}
	}
	if nQubits <= 0 {
		// Infer maximum qubit index referenced when declaration is omitted.
		for _, m := range reBracketIdx.FindAllStringSubmatch(program, -1) {
			if idx, err := strconv.Atoi(m[1]); err == nil && idx+1 > nQubits {
				nQubits = idx + 1
			}
		}
	}
	if nQubits <= 0 {
		nQubits = 2
	}
	if nQubits > 16 {
		return nil, 0, fmt.Errorf("local statevector simulator supports up to 16 qubits (got %d)", nQubits)
	}

	dim := 1 << nQubits
	state := make([]complex128, dim)
	state[0] = 1

	for _, raw := range lines {
		line := cleanQASMLine(raw)
		if line == "" || strings.HasPrefix(line, "OPENQASM") || strings.HasPrefix(line, "include ") ||
			strings.HasPrefix(line, "qubit") || strings.HasPrefix(line, "bit") || strings.Contains(line, "measure") {
			continue
		}
		if m := reGate2.FindStringSubmatch(line); len(m) == 5 {
			gate := strings.ToLower(m[1])
			angle, err := parseQASMAngle(m[2])
			if err != nil {
				return nil, 0, err
			}
			a, okA := parseQubitIndex(m[3])
			b, okB := parseQubitIndex(m[4])
			if okA && okB && a < nQubits && b < nQubits && a != b {
				applyTwoQubitGate(state, nQubits, gate, angle, a, b)
			}
			continue
		}
		if m := reGate1.FindStringSubmatch(line); len(m) == 4 {
			gate := strings.ToLower(m[1])
			angle, err := parseQASMAngle(m[2])
			if err != nil {
				return nil, 0, err
			}
			if idx, ok := parseQubitIndex(m[3]); ok {
				if idx < nQubits {
					applySingleQubitGate(state, nQubits, gate, angle, idx)
				}
			} else {
				// Register-wide gate (e.g. `h q;`)
				for q := 0; q < nQubits; q++ {
					applySingleQubitGate(state, nQubits, gate, angle, q)
				}
			}
		}
	}

	cdf := make([]float64, dim)
	total := 0.0
	for i, amp := range state {
		p := real(amp)*real(amp) + imag(amp)*imag(amp)
		total += p
		cdf[i] = total
	}
	if total <= 0 {
		cdf[0] = 1
		total = 1
	}

	rng := newCryptoSeededRand()
	counts := make(map[string]int)
	for s := 0; s < shots; s++ {
		r := rng.Float64() * total
		idx := sort.SearchFloat64s(cdf, r)
		if idx >= dim {
			idx = dim - 1
		}
		counts[formatBitstring(idx, nQubits)]++
	}
	return counts, nQubits, nil
}

func cleanQASMLine(raw string) string {
	if i := strings.Index(raw, "//"); i >= 0 {
		raw = raw[:i]
	}
	return strings.TrimSpace(raw)
}

func parseQubitIndex(tok string) (int, bool) {
	m := reBracketIdx.FindStringSubmatch(tok)
	if len(m) != 2 {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	return n, err == nil && n >= 0
}

func parseQASMAngle(expr string) (float64, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return 0, nil
	}
	if expr == "pi" {
		return math.Pi, nil
	}
	if expr == "-pi" {
		return -math.Pi, nil
	}
	return strconv.ParseFloat(expr, 64)
}

func applySingleQubitGate(state []complex128, nQubits int, gate string, theta float64, target int) {
	var u00, u01, u10, u11 complex128
	invSqrt2 := complex(1/math.Sqrt2, 0)
	switch gate {
	case "h":
		u00, u01, u10, u11 = invSqrt2, invSqrt2, invSqrt2, -invSqrt2
	case "x":
		u01, u10 = 1, 1
	case "y":
		u01, u10 = complex(0, -1), complex(0, 1)
	case "z":
		u00, u11 = 1, -1
	case "rx":
		c := complex(math.Cos(theta/2), 0)
		s := complex(0, -math.Sin(theta/2))
		u00, u01, u10, u11 = c, s, s, c
	case "ry":
		c := complex(math.Cos(theta/2), 0)
		s := complex(math.Sin(theta/2), 0)
		u00, u01, u10, u11 = c, -s, s, c
	case "rz":
		u00 = cmplx.Exp(complex(0, -theta/2))
		u11 = cmplx.Exp(complex(0, theta/2))
	default:
		return
	}
	bit := 1 << target
	dim := 1 << nQubits
	for i := 0; i < dim; i++ {
		if i&bit != 0 {
			continue
		}
		j := i | bit
		a0, a1 := state[i], state[j]
		state[i] = u00*a0 + u01*a1
		state[j] = u10*a0 + u11*a1
	}
}

func applyTwoQubitGate(state []complex128, nQubits int, gate string, theta float64, a, b int) {
	dim := 1 << nQubits
	bitA := 1 << a
	bitB := 1 << b
	switch gate {
	case "cx", "cnot":
		for i := 0; i < dim; i++ {
			if (i&bitA) != 0 && (i&bitB) == 0 {
				j := i | bitB
				state[i], state[j] = state[j], state[i]
			}
		}
	case "cz":
		for i := 0; i < dim; i++ {
			if (i&bitA) != 0 && (i&bitB) != 0 {
				state[i] = -state[i]
			}
		}
	case "rzz":
		samePhase := cmplx.Exp(complex(0, -theta/2))
		diffPhase := cmplx.Exp(complex(0, theta/2))
		for i := 0; i < dim; i++ {
			ba := (i & bitA) != 0
			bb := (i & bitB) != 0
			if ba == bb {
				state[i] *= samePhase
			} else {
				state[i] *= diffPhase
			}
		}
	}
}

func formatBitstring(basis, nQubits int) string {
	buf := make([]byte, nQubits)
	for i := 0; i < nQubits; i++ {
		if (basis & (1 << i)) != 0 {
			buf[i] = '1'
		} else {
			buf[i] = '0'
		}
	}
	return string(buf)
}

func topBitstring(counts map[string]int) string {
	best, maxC := "", -1
	for k, c := range counts {
		if c > maxC || (c == maxC && k < best) {
			best, maxC = k, c
		}
	}
	return best
}

func simulateLocalQUBO(program string, shots int) (map[string]int, string, float64, error) {
	var raw struct {
		Q         map[string]float64 `json:"Q"`
		Variables int                `json:"variables"`
	}
	if strings.TrimSpace(program) == "" {
		return nil, "", 0, fmt.Errorf("QUBO program JSON is empty")
	}
	if err := json.Unmarshal([]byte(program), &raw); err != nil {
		return nil, "", 0, fmt.Errorf("parse QUBO JSON: %w", err)
	}
	if len(raw.Q) == 0 {
		lin, quad := parseQUBOTerms(program)
		raw.Q = map[string]float64{}
		for k, v := range lin {
			raw.Q[k+","+k] = v
		}
		for k, v := range quad {
			raw.Q[k] = v
		}
	}
	n := raw.Variables
	type edge struct {
		j int
		w float64
	}
	diag := make(map[int]float64)
	adj := make(map[int][]edge)
	for key, w := range raw.Q {
		if w == 0 {
			continue
		}
		parts := strings.Split(strings.TrimSpace(key), ",")
		if len(parts) != 2 {
			continue
		}
		i, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		j, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil || i < 0 || j < 0 {
			continue
		}
		if i+1 > n {
			n = i + 1
		}
		if j+1 > n {
			n = j + 1
		}
		if i == j {
			diag[i] += w
		} else {
			adj[i] = append(adj[i], edge{j: j, w: w})
			adj[j] = append(adj[j], edge{j: i, w: w})
		}
	}
	if n <= 0 {
		return nil, "", 0, fmt.Errorf("QUBO problem has zero variables")
	}

	rng := newCryptoSeededRand()
	x := make([]int, n)
	best := make([]int, n)
	curE := 0.0
	bestE := 0.0

	restarts := 6
	sweeps := 400
	for r := 0; r < restarts; r++ {
		for i := 0; i < n; i++ {
			x[i] = rng.IntN(2)
		}
		curE = 0
		for i := 0; i < n; i++ {
			if x[i] == 1 {
				curE += diag[i]
				for _, e := range adj[i] {
					if e.j > i && x[e.j] == 1 {
						curE += e.w
					}
				}
			}
		}
		if r == 0 || curE < bestE {
			bestE = curE
			copy(best, x)
		}
		for s := 0; s < sweeps; s++ {
			temp := 8.0 * math.Pow(0.01/8.0, float64(s)/float64(sweeps))
			for i := 0; i < n; i++ {
				coupling := 0.0
				for _, e := range adj[i] {
					if x[e.j] == 1 {
						coupling += e.w
					}
				}
				sign := 1.0
				if x[i] == 1 {
					sign = -1.0
				}
				delta := sign * (diag[i] + coupling)
				if delta <= 0 || rng.Float64() < math.Exp(-delta/temp) {
					x[i] ^= 1
					curE += delta
					if curE < bestE {
						bestE = curE
						copy(best, x)
					}
				}
			}
		}
	}

	var sb strings.Builder
	for _, b := range best {
		if b == 1 {
			sb.WriteByte('1')
		} else {
			sb.WriteByte('0')
		}
	}
	bits := sb.String()
	return map[string]int{bits: shots}, bits, math.Round(bestE*100) / 100, nil
}
