package qai

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// SDKSpec describes one supported quantum or PQC SDK entry.
type SDKSpec struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Vendor           VendorID `json:"vendor"`
	Category         string   `json:"category"` // simulator | cloud | pqc
	Description      string   `json:"description"`
	Packages         []string `json:"packages,omitempty"`
	ImportCheck      string   `json:"import_check,omitempty"`
	InstallCmd       string   `json:"install_cmd"`
	BuiltIn          bool     `json:"built_in"`
	AutoConfigVendor VendorID `json:"auto_config_vendor,omitempty"`
	AutoConfigURL    string   `json:"auto_config_url,omitempty"`
}

// SDKStatus adds runtime installation status to SDKSpec.
type SDKStatus struct {
	SDKSpec
	Installed       bool   `json:"installed"`
	PythonAvailable bool   `json:"python_available"`
	VenvPath        string `json:"venv_path,omitempty"`
}

// SDKInstallResult reports the outcome of installing an allowlisted SDK.
type SDKInstallResult struct {
	ID                 string `json:"id"`
	OK                 bool   `json:"ok"`
	Output             string `json:"output,omitempty"`
	Error              string `json:"error,omitempty"`
	VenvPath           string `json:"venv_path,omitempty"`
	ProviderConfigured bool   `json:"provider_configured"`
	ProviderID         int64  `json:"provider_id,omitempty"`
	RequiresCredential bool   `json:"requires_credential,omitempty"`
}

// TestPreset is a ready-to-run automated PQC and quantum test configuration.
type TestPreset struct {
	ID            string   `json:"id"`
	Title         string   `json:"title"`
	Standard      string   `json:"standard"`
	Summary       string   `json:"summary"`
	Category      string   `json:"category"`
	RecommendedPQ string   `json:"recommended_pq"`
	Sample        string   `json:"sample"`
	CircuitQASM   string   `json:"circuit_qasm,omitempty"`
	Checklist     []string `json:"checklist"`
}

// TestPresetResult contains the automated assessment and simulator verification.
type TestPresetResult struct {
	Preset        TestPreset `json:"preset"`
	PQC           PQCSummary `json:"pqc"`
	CircuitResult *Result    `json:"circuit_result,omitempty"`
	SimulatorUsed string     `json:"simulator_used,omitempty"`
	Passed        bool       `json:"passed"`
	FindingNote   string     `json:"finding_note"`
}

var sdkCatalog = []SDKSpec{
	{
		ID:               "quartex-local-sim",
		Name:             "QUARTEX Built-in Simulator",
		Vendor:           "qiskit-aer",
		Category:         "simulator",
		Description:      "In-process OpenQASM 3 statevector, QUBO simulated annealing, and QRNG engine. Works immediately with zero external setup.",
		InstallCmd:       "Built-in (auto-configure local://in-process)",
		BuiltIn:          true,
		AutoConfigVendor: "qiskit-aer",
		AutoConfigURL:    "local://in-process",
	},
	{
		ID:               "qiskit-aer",
		Name:             "Qiskit & Qiskit Aer",
		Vendor:           "qiskit-aer",
		Category:         "simulator",
		Description:      "IBM Qiskit SDK, Qiskit Aer simulator, and IBM Quantum Runtime client.",
		Packages:         []string{"qiskit", "qiskit-aer", "qiskit-ibm-runtime"},
		ImportCheck:      "qiskit_aer",
		InstallCmd:       "~/.artex/qai-venv/bin/pip install qiskit qiskit-aer qiskit-ibm-runtime",
		AutoConfigVendor: "qiskit-aer",
		AutoConfigURL:    "local://in-process",
	},
	{
		ID:               "nvidia-cudaq",
		Name:             "NVIDIA CUDA-Q",
		Vendor:           "nvidia-quantum",
		Category:         "simulator",
		Description:      "NVIDIA CUDA-Q quantum acceleration SDK and local GPU simulator.",
		Packages:         []string{"cudaq"},
		ImportCheck:      "cudaq",
		InstallCmd:       "~/.artex/qai-venv/bin/pip install cudaq",
		AutoConfigVendor: "nvidia-quantum",
		AutoConfigURL:    "local://in-process",
	},
	{
		ID:               "aws-braket",
		Name:             "Amazon Braket SDK",
		Vendor:           "aws-braket",
		Category:         "cloud",
		Description:      "AWS Braket Python SDK for circuit execution and annealing tasks.",
		Packages:         []string{"amazon-braket-sdk"},
		ImportCheck:      "braket",
		InstallCmd:       "~/.artex/qai-venv/bin/pip install amazon-braket-sdk",
		AutoConfigVendor: "aws-braket",
	},
	{
		ID:               "azure-quantum",
		Name:             "Azure Quantum SDK",
		Vendor:           "azure-quantum",
		Category:         "cloud",
		Description:      "Microsoft Azure Quantum SDK for Q#, IonQ, Quantinuum, and QIO targets.",
		Packages:         []string{"azure-quantum"},
		ImportCheck:      "azure.quantum",
		InstallCmd:       "~/.artex/qai-venv/bin/pip install azure-quantum",
		AutoConfigVendor: "azure-quantum",
	},
	{
		ID:               "dwave-ocean",
		Name:             "D-Wave Ocean SDK",
		Vendor:           "dwave",
		Category:         "cloud",
		Description:      "D-Wave Ocean tools for QUBO and Ising annealing via Leap.",
		Packages:         []string{"dwave-ocean-sdk"},
		ImportCheck:      "dwave.system",
		InstallCmd:       "~/.artex/qai-venv/bin/pip install dwave-ocean-sdk",
		AutoConfigVendor: "dwave",
	},
	{
		ID:               "pennylane",
		Name:             "Xanadu PennyLane",
		Vendor:           "xanadu",
		Category:         "cloud",
		Description:      "PennyLane differentiable quantum programming and photonic SDK.",
		Packages:         []string{"pennylane"},
		ImportCheck:      "pennylane",
		InstallCmd:       "~/.artex/qai-venv/bin/pip install pennylane",
		AutoConfigVendor: "xanadu",
	},
	{
		ID:          "liboqs-pqc",
		Name:        "Open Quantum Safe (liboqs-python)",
		Vendor:      "qai-gateway",
		Category:    "pqc",
		Description: "Python bindings for ML-KEM, ML-DSA, and hybrid post-quantum primitives.",
		Packages:    []string{"liboqs-python"},
		ImportCheck: "oqs",
		InstallCmd:  "~/.artex/qai-venv/bin/pip install liboqs-python",
	},
}

// SDKCatalog returns a copy of all allowlisted SDK entries.
func SDKCatalog() []SDKSpec {
	out := make([]SDKSpec, len(sdkCatalog))
	for i, s := range sdkCatalog {
		out[i] = s
		out[i].Packages = append([]string(nil), s.Packages...)
	}
	return out
}

func sdkByID(id string) (SDKSpec, bool) {
	id = strings.TrimSpace(strings.ToLower(id))
	for _, s := range sdkCatalog {
		if s.ID == id {
			return s, true
		}
	}
	return SDKSpec{}, false
}

func qaiVenvDir() string {
	if raw := strings.TrimSpace(os.Getenv("ARTEX_QAI_VENV")); raw != "" {
		return raw
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return filepath.Join(os.TempDir(), "artex-qai-venv")
	}
	return filepath.Join(home, ".artex", "qai-venv")
}

func qaiVenvPython(venvDir string) string {
	if runtime.GOOS == "windows" {
		return filepath.Join(venvDir, "Scripts", "python.exe")
	}
	return filepath.Join(venvDir, "bin", "python")
}

// DetectSDKStatus inspects whether Python and each allowlisted SDK are installed.
// It prefers ARTEX's isolated virtualenv (~/.artex/qai-venv) and falls back to python3 on PATH.
func DetectSDKStatus(ctx context.Context) []SDKStatus {
	venvDir := qaiVenvDir()
	venvPy := qaiVenvPython(venvDir)
	pyCmd := ""
	if info, err := os.Stat(venvPy); err == nil && !info.IsDir() {
		pyCmd = venvPy
	} else if _, pyErr := exec.LookPath("python3"); pyErr == nil {
		pyCmd = "python3"
	}
	pyAvail := pyCmd != ""
	found := map[string]bool{}

	if pyAvail {
		tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		// Static probe script over fixed module names (no user input).
		probe := `import importlib.util, json
mods = ["qiskit_aer", "cudaq", "braket", "azure.quantum", "dwave.system", "pennylane", "oqs"]
out = {}
for m in mods:
    try:
        out[m] = importlib.util.find_spec(m) is not None
    except Exception:
        out[m] = False
print(json.dumps(out))`
		outBytes, err := exec.CommandContext(tctx, pyCmd, "-c", probe).Output()
		if err == nil {
			_ = json.Unmarshal(outBytes, &found)
		}
	}

	res := make([]SDKStatus, 0, len(sdkCatalog))
	for _, s := range sdkCatalog {
		cp := s
		cp.Packages = append([]string(nil), s.Packages...)
		installed := s.BuiltIn || (s.ImportCheck != "" && found[s.ImportCheck])
		res = append(res, SDKStatus{
			SDKSpec:         cp,
			Installed:       installed,
			PythonAvailable: pyAvail,
			VenvPath:        venvDir,
		})
	}
	return res
}

// InstallSDK installs one allowlisted SDK inside an isolated ARTEX virtualenv
// (~/.artex/qai-venv or ARTEX_QAI_VENV) to avoid system PEP 668 conflicts.
func InstallSDK(ctx context.Context, id string) (*SDKInstallResult, error) {
	spec, ok := sdkByID(id)
	if !ok {
		return nil, fmt.Errorf("unknown SDK id %q", id)
	}
	venvDir := qaiVenvDir()
	if spec.BuiltIn {
		return &SDKInstallResult{
			ID:       spec.ID,
			OK:       true,
			VenvPath: venvDir,
			Output:   "Built-in in-process QUARTEX simulator is ready.",
		}, nil
	}
	if _, err := exec.LookPath("python3"); err != nil {
		return &SDKInstallResult{
			ID:       spec.ID,
			OK:       false,
			VenvPath: venvDir,
			Error:    "python3 is not available on PATH",
		}, nil
	}
	tctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	venvPy := qaiVenvPython(venvDir)
	if _, err := os.Stat(venvPy); err != nil {
		if mkErr := os.MkdirAll(filepath.Dir(venvDir), 0o755); mkErr != nil {
			return &SDKInstallResult{ID: spec.ID, OK: false, VenvPath: venvDir, Error: mkErr.Error()}, nil
		}
		if out, venvErr := exec.CommandContext(tctx, "python3", "-m", "venv", venvDir).CombinedOutput(); venvErr != nil {
			return &SDKInstallResult{
				ID:       spec.ID,
				OK:       false,
				VenvPath: venvDir,
				Output:   strings.TrimSpace(string(out)),
				Error:    "create venv: " + venvErr.Error(),
			}, nil
		}
	}
	args := append([]string{"-m", "pip", "install"}, spec.Packages...)
	out, err := exec.CommandContext(tctx, venvPy, args...).CombinedOutput()
	outStr := strings.TrimSpace(string(out))
	if len(outStr) > 4096 {
		outStr = outStr[len(outStr)-4096:]
	}
	if err != nil {
		return &SDKInstallResult{
			ID:       spec.ID,
			OK:       false,
			VenvPath: venvDir,
			Output:   outStr,
			Error:    err.Error(),
		}, nil
	}
	return &SDKInstallResult{
		ID:       spec.ID,
		OK:       true,
		VenvPath: venvDir,
		Output:   outStr,
	}, nil
}

const defaultBellQASM3 = `OPENQASM 3.0;
include "stdgates.inc";
qubit[2] q;
bit[2] c;
h q[0];
cx q[0], q[1];
c = measure q;`

var testPresets = []TestPreset{
	{
		ID:            "pqc",
		Title:         "PQC — Post-Quantum Cryptography Baseline",
		Standard:      "NIST PQC (FIPS 203 / 204 / 205)",
		Summary:       "Algorithms a quantum computer cannot break. Scans mixed classical endpoints to identify RSA, ECDH, ECDSA, and weak symmetric ciphers that require migration.",
		Category:      "baseline",
		RecommendedPQ: "ML-KEM-768 + ML-DSA-65 + AES-256-GCM",
		Sample: strings.Join([]string{
			"ssl_protocols TLSv1.2 TLSv1.3;",
			"ssl_ciphers TLS_RSA_WITH_AES_128_GCM_SHA256:ECDHE-RSA-AES128-GCM-SHA256;",
			"jwt_alg RS256",
			"ssh_host_key ssh-rsa",
		}, "\n"),
		CircuitQASM: defaultBellQASM3,
		Checklist: []string{
			"Identify RSA, ECDH, ECDSA, and DH keys across TLS, SSH, VPN, and JWT.",
			"Upgrade symmetric ciphers to AES-256 and hashes to SHA-384/SHA-512.",
			"Enable crypto-agility across certificates and API gateways.",
		},
	},
	{
		ID:            "ml-kem",
		Title:         "ML-KEM — Key Encapsulation (FIPS 203)",
		Standard:      "NIST FIPS 203 (ML-KEM-768)",
		Summary:       "The standard for agreeing on a secret key. Replaces RSA key transport and classical Diffie-Hellman key exchange.",
		Category:      "key-exchange",
		RecommendedPQ: "ML-KEM-768 (FIPS 203)",
		Sample: strings.Join([]string{
			"key_exchange RSA-2048 ECDH-P256 DHE-modp2048",
			"ssl_ciphers TLS_RSA_WITH_AES_256_GCM_SHA384:DHE-RSA-AES256-GCM-SHA384",
		}, "\n"),
		CircuitQASM: defaultBellQASM3,
		Checklist: []string{
			"Replace static RSA key transport and finite-field DHE with ML-KEM-768.",
			"Verify TLS/VPN peer support for ML-KEM encapsulation sizes (1184B public key).",
			"Rotate session keys frequently and disable TLS_RSA_* cipher suites.",
		},
	},
	{
		ID:            "ml-dsa",
		Title:         "ML-DSA — Digital Signatures (FIPS 204)",
		Standard:      "NIST FIPS 204 (ML-DSA-65)",
		Summary:       "The standard for digital signatures. Replaces RSA and ECDSA signatures for tokens, certificates, and code signing.",
		Category:      "signatures",
		RecommendedPQ: "ML-DSA-65 (FIPS 204) / SLH-DSA (FIPS 205)",
		Sample: strings.Join([]string{
			"jwt_alg RS256 ES256",
			"x509_sig sha256WithRSAEncryption ecdsa-with-SHA256",
			"ssh_host_key ecdsa-sha2-nistp256",
		}, "\n"),
		CircuitQASM: defaultBellQASM3,
		Checklist: []string{
			"Migrate JWT/OIDC signing from RS256/ES256 to ML-DSA-65 where supported.",
			"Plan dual-signed or hybrid X.509 certificate chains for long-lived CAs.",
			"Test firmware/package verification buffers for ~3.3KB ML-DSA signatures.",
		},
	},
	{
		ID:            "hybrid",
		Title:         "Hybrid Cryptography (Classical + PQC)",
		Standard:      "IETF Hybrid PQ Transition",
		Summary:       "A classical and a post-quantum algorithm used together, remaining safe if either one holds.",
		Category:      "hybrid",
		RecommendedPQ: "Hybrid X25519+ML-KEM-768 & ECDSA+ML-DSA-65",
		Sample: strings.Join([]string{
			"tls_groups X25519 secp256r1 # missing ML-KEM hybrid component",
			"ikev2_proposal aes256-sha256-modp2048 # classical DH without RFC 9370 PPK/hybrid",
		}, "\n"),
		CircuitQASM: defaultBellQASM3,
		Checklist: []string{
			"Combine classical X25519/ECDH with ML-KEM-768 using a NIST/IETF KDF combiner.",
			"For IKEv2 VPNs, enable RFC 9370 multiple key exchanges or PPK.",
			"Log negotiated named groups in TLS telemetry to track hybrid adoption.",
		},
	},
	{
		ID:            "x25519mlkem768",
		Title:         "X25519MLKEM768 — TLS 1.3 Default Hybrid",
		Standard:      "TLS 1.3 IANA Group X25519MLKEM768 (0x11ec)",
		Summary:       "The hybrid key exchange for TLS 1.3 that modern libraries offer by default to protect against CRQC attacks.",
		Category:      "tls",
		RecommendedPQ: "TLS 1.3 with X25519MLKEM768 (0x11ec)",
		Sample: strings.Join([]string{
			"ssl_protocols TLSv1.2 TLSv1.3;",
			"ssl_ecdh_curve X25519:prime256v1; # X25519MLKEM768 not enabled",
			"handshake_check: ClientHello offers X25519 only",
		}, "\n"),
		CircuitQASM: defaultBellQASM3,
		Checklist: []string{
			"Enable OpenSSL >= 3.5 / BoringSSL / Go >= 1.24 TLS 1.3 X25519MLKEM768.",
			"Verify load balancers and WAFs allow larger TLS 1.3 ClientHello key_share extensions.",
			"Retire TLS 1.2 non-hybrid suites on external internet-facing endpoints.",
		},
	},
	{
		ID:            "hndl",
		Title:         "Harvest Now, Decrypt Later (HNDL)",
		Standard:      "QUARTEX-QDT Risk Model",
		Summary:       "Recording encrypted traffic today to decrypt it once a fault-tolerant quantum computer exists.",
		Category:      "threat-model",
		RecommendedPQ: "Immediate X25519MLKEM768 for data with >= 5y confidentiality",
		Sample: strings.Join([]string{
			"tls_session: TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256 data_retention=15y public=true",
			"vpn_tunnel: IKEv2 modp2048 traffic_captured=true",
			"archive_key_wrap: RSA-2048",
		}, "\n"),
		CircuitQASM: defaultBellQASM3,
		Checklist: []string{
			"Identify public traffic with confidentiality retention > (CRQC_year - current_year).",
			"Prioritize TLS 1.3 X25519MLKEM768 and VPN RFC 9370 upgrades before long-term secrets leak.",
			"Run QUARTEX-QDT Dynamic Waves to schedule migrations inside open migration windows.",
		},
	},
}

// TestPresets returns all built-in PQC and quantum test configurations.
func TestPresets() []TestPreset {
	out := make([]TestPreset, len(testPresets))
	for i, p := range testPresets {
		out[i] = p
		out[i].Checklist = append([]string(nil), p.Checklist...)
	}
	return out
}

// RunTestPreset runs automated PQC analysis and local quantum simulator
// verification for the chosen preset.
func RunTestPreset(ctx context.Context, presetID string, engine *Engine) (*TestPresetResult, error) {
	presetID = strings.TrimSpace(strings.ToLower(presetID))
	var chosen *TestPreset
	for i := range testPresets {
		if testPresets[i].ID == presetID {
			chosen = &testPresets[i]
			break
		}
	}
	if chosen == nil {
		return nil, fmt.Errorf("unknown QUARTEX test preset %q", presetID)
	}
	pqc := SummarizePQC(chosen.Sample)

	var circuitRes *Result
	simUsed := "in-process-fallback"
	if chosen.CircuitQASM != "" {
		req := Request{
			Kind:    JobCircuit,
			Program: chosen.CircuitQASM,
			Shots:   100,
			Params:  map[string]any{"preset": chosen.ID},
		}
		if engine != nil {
			if active, ok := engine.Active(); ok && IsLocalSimulator(active) {
				if job, err := engine.Submit(ctx, string(active.Vendor), req); err == nil && job != nil {
					r := UnmarshalResult(job.Result)
					circuitRes = &r
					simUsed = fmt.Sprintf("%s (%s)", active.Name, active.Vendor)
				}
			}
		}
		if circuitRes == nil {
			_, r, err := RunLocalSimulator(ProviderConfig{
				Name:    "QUARTEX Built-in Simulator",
				Vendor:  "qiskit-aer",
				BaseURL: "local://in-process",
			}, req)
			if err == nil && r != nil {
				circuitRes = r
				simUsed = "QUARTEX Built-in Simulator (local://in-process)"
			}
		}
	}

	note := fmt.Sprintf("Detected %d PQC finding(s) for %s. Quantum circuit verified via %s.", len(pqc.Issues), chosen.Standard, simUsed)
	if len(pqc.Issues) == 0 {
		note = fmt.Sprintf("Baseline scan completed for %s; follow checklist to verify runtime negotiation.", chosen.Standard)
	}

	return &TestPresetResult{
		Preset:        *chosen,
		PQC:           pqc,
		CircuitResult: circuitRes,
		SimulatorUsed: simUsed,
		Passed:        len(pqc.Issues) > 0 && circuitRes != nil && circuitRes.State == StateCompleted,
		FindingNote:   note,
	}, nil
}
