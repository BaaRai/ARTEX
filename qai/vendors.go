// Package qai implements QUARTEX's Quantum AI layer: one vendor-neutral
// abstraction over the quantum compute and quantum-machine-learning vendors
// ARTEX can use from an authorized red-team engagement.
//
// Nothing in this package executes offensive actions by itself. It submits
// programs (circuits, annealing models, sampling requests, inference prompts)
// to operator-configured endpoints and returns normalized results. Target
// selection, approvals and scope enforcement stay in the existing ARTEX guard
// and intercept layers.
package qai

import (
	"fmt"
	"sort"
	"strings"
)

// VendorID is the stable identifier of a Quantum AI backend. It is stored in
// qai_providers.vendor and exposed on the API, so values are part of the
// persistent contract and must not be renamed.
type VendorID string

// Capability describes one operation a vendor can perform. A provider may
// support any subset; the engine refuses requests outside that subset before
// any network call is made.
type Capability string

const (
	CapCircuit   Capability = "circuit"    // gate-based circuit execution / sampling
	CapAnnealing Capability = "annealing"  // QUBO / Ising annealing and hybrid solvers
	CapSampling  Capability = "sampling"   // generic probability sampling
	CapInference Capability = "inference"  // quantum / hybrid ML inference (QAI as an LLM backend)
	CapQRNG      Capability = "qrng"       // quantum random number generation
	CapErrorMit  Capability = "mitigation" // error mitigation / noise simulation
	CapSimulator Capability = "simulator"  // local or hosted simulator
)

// AuthScheme is the credential scheme used against a vendor endpoint.
type AuthScheme string

const (
	AuthNone       AuthScheme = "none"
	AuthBearer     AuthScheme = "bearer"
	AuthAPIKey     AuthScheme = "api-key"
	AuthAWS        AuthScheme = "aws-sigv4"
	AuthAzureToken AuthScheme = "azure-token"
	AuthOAuth2     AuthScheme = "oauth2" // client-credentials token exchange
)

// Vendor is one entry of the built-in catalogue. Endpoint fields are defaults
// only: operators can override every one of them from the UI or the
// ARTEX_QAI_* environment variables (self-hosted clouds, proxies, gateways).
type Vendor struct {
	ID           VendorID     `json:"id"`
	Name         string       `json:"name"`
	Family       string       `json:"family"`       // gate | annealing | photonic | neutral-atom | simulator | hybrid | control | gateway
	Auth         AuthScheme   `json:"auth"`         // default credential scheme
	BaseURL      string       `json:"base_url"`     // default API root; "" = operator must supply one
	Capabilities []Capability `json:"capabilities"` // supported operations
	Languages    []string     `json:"languages"`    // program formats accepted by the adapter
	Note         string       `json:"note"`         // operator-facing caveat
}

var catalogue = []Vendor{
	{ID: "ibm-quantum", Name: "IBM Quantum / Qiskit Runtime", Family: "gate", Auth: AuthBearer, BaseURL: "https://api.quantum-computing.ibm.com", Capabilities: []Capability{CapCircuit, CapSampling, CapInference, CapErrorMit}, Languages: []string{"openqasm3", "qiskit-primitives"}, Note: "Validated wire fixture: Qiskit Runtime primitives with IBM-API-Version header and Sampler V2 result parsing."},
	{ID: "azure-quantum", Name: "Microsoft Azure Quantum", Family: "hybrid", Auth: AuthAzureToken, BaseURL: "https://management.azure.com", Capabilities: []Capability{CapCircuit, CapAnnealing, CapSampling, CapInference}, Languages: []string{"qsharp", "openqasm3"}, Note: "Uses Azure AD token and workspace options (recommended via gateway or Azure Blob-backed target)."},
	{ID: "aws-braket", Name: "Amazon Braket", Family: "hybrid", Auth: AuthAWS, BaseURL: "https://braket.us-east-1.amazonaws.com", Capabilities: []Capability{CapCircuit, CapAnnealing, CapSampling, CapInference}, Languages: []string{"openqasm3", "quil"}, Note: "Validated wire fixture: AWS SigV4 signed requests, deviceArn/S3 options, and Braket schema envelopes."},
	{ID: "google-quantum", Name: "Google Quantum AI", Family: "gate", Auth: AuthOAuth2, BaseURL: "https://quantum.googleapis.com", Capabilities: []Capability{CapCircuit, CapSampling, CapSimulator}, Languages: []string{"cirq-json", "openqasm3"}, Note: "Google Cloud project + service-account token; default target is the Aer-like simulator."},
	{ID: "dwave", Name: "D-Wave Leap / Ocean", Family: "annealing", Auth: AuthBearer, BaseURL: "https://cloud.dwavesys.com/leap", Capabilities: []Capability{CapAnnealing, CapSampling, CapInference}, Languages: []string{"bqm", "qubo"}, Note: "Validated wire fixture: SAPI X-Auth-Token / Bearer QUBO payload and answer.solutions normalization."},
	{ID: "ionq", Name: "IonQ Cloud", Family: "gate", Auth: AuthBearer, BaseURL: "https://api.ionq.co", Capabilities: []Capability{CapCircuit, CapSampling, CapInference}, Languages: []string{"openqasm3", "ionq-json"}, Note: "Trapped-ion gates; also reachable through Azure Quantum and AWS Braket."},
	{ID: "rigetti", Name: "Rigetti QCS", Family: "gate", Auth: AuthBearer, BaseURL: "https://qcs.rigetti.com", Capabilities: []Capability{CapCircuit, CapSampling}, Languages: []string{"quil", "openqasm3"}, Note: "Quil programs; QCS account and quantum processor id are provider options."},
	{ID: "quantinuum", Name: "Quantinuum H-Series", Family: "gate", Auth: AuthOAuth2, BaseURL: "https://qapi.quantinuum.com", Capabilities: []Capability{CapCircuit, CapSampling, CapErrorMit}, Languages: []string{"openqasm3", "pytket"}, Note: "OAuth2 client credentials; H-Series devices and emulator."},
	{ID: "xanadu", Name: "Xanadu / PennyLane", Family: "photonic", Auth: AuthAPIKey, BaseURL: "https://api.xanadu.ai", Capabilities: []Capability{CapCircuit, CapSampling, CapInference}, Languages: []string{"blackbird", "pennylane", "strawberryfields"}, Note: "Photonic quantum computing and PennyLane quantum-ML devices."},
	{ID: "quera", Name: "QuEra Aquila", Family: "neutral-atom", Auth: AuthAWS, BaseURL: "https://braket.us-east-1.amazonaws.com", Capabilities: []Capability{CapCircuit, CapSampling, CapAnnealing}, Languages: []string{"openqasm3", "aquila-json"}, Note: "Neutral-atom analog simulation; normally reached via Amazon Braket."},
	{ID: "pasqal", Name: "Pasqal", Family: "neutral-atom", Auth: AuthOAuth2, BaseURL: "https://api.pasqal.com", Capabilities: []Capability{CapCircuit, CapSampling, CapAnnealing}, Languages: []string{"openqasm3", "pytket"}, Note: "Neutral-atom processor and emulator via Pasqal Cloud."},
	{ID: "aqt", Name: "Alpine Quantum Technologies (AQT)", Family: "gate", Auth: AuthAPIKey, BaseURL: "https://api.aqt.eu", Capabilities: []Capability{CapCircuit, CapSampling}, Languages: []string{"openqasm3", "cqasm"}, Note: "Trapped-ion device; API key issued by AQT."},
	{ID: "quantum-inspire", Name: "Quantum Inspire (QuTech)", Family: "gate", Auth: AuthBearer, BaseURL: "https://api.quantum-inspire.com", Capabilities: []Capability{CapCircuit, CapSampling, CapSimulator}, Languages: []string{"cqasm"}, Note: "QuTech cloud with spin-2 and Starmon-5 backends."},
	{ID: "fujitsu", Name: "Fujitsu Digital Annealer", Family: "annealing", Auth: AuthAPIKey, BaseURL: "https://daas.fujitsu.com", Capabilities: []Capability{CapAnnealing, CapSampling}, Languages: []string{"qubo", "ising"}, Note: "Quantum-inspired digital annealer; solves dense QUBO models."},
	{ID: "toshiba", Name: "Toshiba SQBM+", Family: "annealing", Auth: AuthAPIKey, BaseURL: "https://sqbm.toshiba.com", Capabilities: []Capability{CapAnnealing, CapSampling, CapInference}, Languages: []string{"qubo", "ising"}, Note: "Simulated bifurcation annealer; hybrid QUBO optimization."},
	{ID: "oneqbit", Name: "1QBit", Family: "hybrid", Auth: AuthAPIKey, BaseURL: "https://api.1qbit.com", Capabilities: []Capability{CapAnnealing, CapInference, CapSampling}, Languages: []string{"qubo", "ising"}, Note: "Quantum-inspired optimization and feature selection services."},
	{ID: "nvidia-quantum", Name: "NVIDIA Quantum / cuQuantum", Family: "simulator", Auth: AuthNone, BaseURL: "local://in-process", Capabilities: []Capability{CapCircuit, CapAnnealing, CapSimulator, CapErrorMit, CapSampling, CapQRNG}, Languages: []string{"cudaq", "openqasm3", "qubo"}, Note: "Runs in-process via QUARTEX simulator (local://in-process) or against a cuQuantum/CUDA-Q HTTP gateway."},
	{ID: "qiskit-aer", Name: "Qiskit Aer (local simulator)", Family: "simulator", Auth: AuthNone, BaseURL: "local://in-process", Capabilities: []Capability{CapCircuit, CapAnnealing, CapSimulator, CapSampling, CapErrorMit, CapQRNG}, Languages: []string{"openqasm3", "qiskit-primitives", "qubo"}, Note: "Runs in-process via QUARTEX simulator (local://in-process) or against a Qiskit HTTP gateway."},
	{ID: "quantum-machines", Name: "Quantum Machines OPX", Family: "control", Auth: AuthAPIKey, BaseURL: "", Capabilities: []Capability{CapCircuit, CapSampling}, Languages: []string{"qua"}, Note: "Pulse-level control; operator must supply the OPX gateway URL."},
	{ID: "qblox", Name: "Qblox Control Stack", Family: "control", Auth: AuthAPIKey, BaseURL: "", Capabilities: []Capability{CapCircuit, CapSampling}, Languages: []string{"qblox-json"}, Note: "Pulse-level control stack; operator must supply the cluster gateway URL."},
	{ID: "qai-gateway", Name: "Quantum-enhanced LLM gateway", Family: "gateway", Auth: AuthBearer, BaseURL: "", Capabilities: []Capability{CapInference, CapCircuit, CapSampling, CapQRNG}, Languages: []string{"openai-compatible", "quartex-json"}, Note: "Generic OpenAI-compatible QAI gateway: use it for quantum/hybrid inference as an LLM backend."},
	{ID: "custom", Name: "Custom / self-hosted QAI endpoint", Family: "hybrid", Auth: AuthBearer, BaseURL: "", Capabilities: []Capability{CapCircuit, CapAnnealing, CapSampling, CapInference, CapQRNG, CapErrorMit, CapSimulator}, Languages: []string{"quartex-json", "openqasm3", "qubo"}, Note: "Bring your own REST endpoint; uses the QUARTEX normalized request/response envelope."},
}

var catalogueByID = func() map[VendorID]Vendor {
	m := make(map[VendorID]Vendor, len(catalogue))
	for _, v := range catalogue {
		m[v.ID] = v
	}
	return m
}()

// Vendors returns a copy of the built-in vendor catalogue, sorted by id.
func Vendors() []Vendor {
	out := append([]Vendor(nil), catalogue...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	for i := range out {
		out[i].Capabilities = append([]Capability(nil), out[i].Capabilities...)
		out[i].Languages = append([]string(nil), out[i].Languages...)
	}
	return out
}

// VendorByID looks up a catalogued vendor.
func VendorByID(id VendorID) (Vendor, bool) {
	v, ok := catalogueByID[id]
	if ok {
		v.Capabilities = append([]Capability(nil), v.Capabilities...)
		v.Languages = append([]string(nil), v.Languages...)
	}
	return v, ok
}

// ParseVendor resolves a vendor string case- and separator-insensitively
// ("IBM-Quantum" → ibm-quantum). Unknown values are returned as-is so custom
// providers can still be constructed, with ok=false.
func ParseVendor(raw string) (VendorID, bool) {
	k := strings.ToLower(strings.NewReplacer(" ", "-", "_", "-").Replace(strings.TrimSpace(raw)))
	if _, ok := catalogueByID[VendorID(k)]; ok {
		return VendorID(k), true
	}
	// Accept the short names operators tend to type.
	aliases := map[string]VendorID{
		"ibm": "ibm-quantum", "qiskit": "ibm-quantum", "azure": "azure-quantum",
		"braket": "aws-braket", "aws": "aws-braket", "google": "google-quantum",
		"cirq": "google-quantum", "leap": "dwave", "ocean": "dwave",
		"pennylane": "xanadu", "h-series": "quantinuum", "aquila": "quera",
		"digital-annealer": "fujitsu", "cudaq": "nvidia-quantum",
	}
	if v, ok := aliases[k]; ok {
		return v, true
	}
	return VendorID(k), false
}

// Supports reports whether a vendor advertises a capability.
func (v Vendor) Supports(c Capability) bool {
	for _, have := range v.Capabilities {
		if have == c {
			return true
		}
	}
	return false
}

// ValidateVendorID fails closed on unknown vendor ids.
func ValidateVendorID(raw string) (VendorID, error) {
	id, ok := ParseVendor(raw)
	if !ok {
		return "", fmt.Errorf("unknown Quantum AI vendor %q (see /api/qai/vendors)", raw)
	}
	return id, nil
}
