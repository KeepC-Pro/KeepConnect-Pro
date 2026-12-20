// Package main implements KeepConnect Pro's native Go multi-core configuration
// validator and Android ABI binary manifest checker for Xray-core, V2Fly,
// Sing-box, Psiphon, and Lyrebird engines.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// CoreEngine identifies a supported Go-based tunneling binary bundled in jniLibs.
type CoreEngine string

const (
	EngineXray     CoreEngine = "xray"
	EngineV2Fly    CoreEngine = "v2fly"
	EngineSingBox  CoreEngine = "sing-box"
	EnginePsiphon  CoreEngine = "psiphon"
	EngineLyrebird CoreEngine = "lyrebird"
)

// CoreBinarySpec describes a native shared library expected inside Android jniLibs.
type CoreBinarySpec struct {
	Engine   CoreEngine `json:"engine"`
	FileName string     `json:"file_name"`
	ABIs     []string   `json:"abis"`
	Required bool       `json:"required"`
}

// DefaultCoreSpecs enumerates the Go native binaries packaged with KeepConnect Pro.
var DefaultCoreSpecs = []CoreBinarySpec{
	{Engine: EngineV2Fly, FileName: "libv2fly.so", ABIs: []string{"arm64-v8a"}, Required: true},
	{Engine: EngineSingBox, FileName: "libgojni.so", ABIs: []string{"arm64-v8a", "armeabi-v7a", "x86", "x86_64"}, Required: true},
	{Engine: EnginePsiphon, FileName: "libpsiphon-tunnel-core.so", ABIs: []string{"arm64-v8a", "armeabi-v7a"}, Required: true},
	{Engine: EngineLyrebird, FileName: "liblyrebird.so", ABIs: []string{"arm64-v8a", "armeabi-v7a"}, Required: true},
}

// OutboundSummary captures key fields extracted from an Xray/V2Fly/Sing-box outbound.
type OutboundSummary struct {
	Tag      string `json:"tag"`
	Protocol string `json:"protocol"`
	Address  string `json:"address,omitempty"`
	Port     int    `json:"port,omitempty"`
	Security string `json:"security,omitempty"`
	SNI      string `json:"sni,omitempty"`
	Network  string `json:"network,omitempty"`
}

// ValidationReport summarizes config or binary manifest validation findings.
type ValidationReport struct {
	Valid     bool              `json:"valid"`
	Engine    string            `json:"engine"`
	Outbounds []OutboundSummary `json:"outbounds,omitempty"`
	Errors    []string          `json:"errors,omitempty"`
	Warnings  []string          `json:"warnings,omitempty"`
}

// BinaryCheckResult holds the verification outcome for one native binary file.
type BinaryCheckResult struct {
	Engine  CoreEngine `json:"engine"`
	ABI     string     `json:"abi"`
	Path    string     `json:"path"`
	Exists  bool       `json:"exists"`
	SizeMB  float64    `json:"size_mb"`
	SHA256  string     `json:"sha256,omitempty"`
	ErrText string     `json:"error,omitempty"`
}

// ParsedVlessURI holds normalized components of a vless:// share link.
type ParsedVlessURI struct {
	UUID        string `json:"uuid"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Security    string `json:"security"`
	Network     string `json:"network"`
	SNI         string `json:"sni"`
	PublicKey   string `json:"pbk,omitempty"`
	ShortID     string `json:"sid,omitempty"`
	Fingerprint string `json:"fp,omitempty"`
	Flow        string `json:"flow,omitempty"`
	Remarks     string `json:"remarks,omitempty"`
}

// ValidatePort ensures a TCP/UDP port lies within the valid 1..65535 range.
func ValidatePort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("port %d out of valid range [1..65535]", port)
	}
	return nil
}

// ValidateHost checks whether host is a valid IPv4/IPv6 literal or DNS hostname.
func ValidateHost(host string) error {
	h := strings.TrimSpace(strings.Trim(host, "[]"))
	if h == "" {
		return errors.New("host cannot be empty")
	}
	if ip := net.ParseIP(h); ip != nil {
		return nil
	}
	if len(h) > 253 {
		return fmt.Errorf("hostname exceeds 253 bytes: %q", h)
	}
	labels := strings.Split(h, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return fmt.Errorf("invalid hostname label %q in %q", lbl, h)
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return fmt.Errorf("hostname label cannot start or end with hyphen: %q", lbl)
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
			if !ok {
				return fmt.Errorf("illegal character %q in hostname %q", c, h)
			}
		}
	}
	return nil
}

// ParseVlessURI parses and validates a VLESS share URI including Reality parameters.
func ParseVlessURI(raw string) (*ParsedVlessURI, error) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(trimmed), "vless://") {
		return nil, errors.New("URI must start with vless://")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("malformed vless URI: %w", err)
	}
	uuid := ""
	if u.User != nil {
		uuid = strings.TrimSpace(u.User.Username())
	}
	if len(uuid) < 8 {
		return nil, errors.New("missing or invalid VLESS user UUID")
	}
	host := u.Hostname()
	if err := ValidateHost(host); err != nil {
		return nil, err
	}
	portStr := u.Port()
	if portStr == "" {
		portStr = "443"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("invalid port %q: %w", portStr, err)
	}
	if err := ValidatePort(port); err != nil {
		return nil, err
	}

	q := u.Query()
	sec := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if sec == "" {
		sec = "none"
	}
	netType := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if netType == "" {
		netType = "tcp"
	}
	sni := strings.TrimSpace(q.Get("sni"))
	if sni == "" {
		sni = strings.TrimSpace(q.Get("peer"))
	}
	pbk := strings.TrimSpace(q.Get("pbk"))
	sid := strings.TrimSpace(q.Get("sid"))

	if sec == "reality" {
		if pbk == "" {
			return nil, errors.New("reality security requires non-empty pbk (public key)")
		}
		if sni == "" {
			return nil, errors.New("reality security requires non-empty sni")
		}
		if sid != "" {
			if len(sid)%2 != 0 || len(sid) > 16 {
				return nil, fmt.Errorf("invalid reality shortId length: %d", len(sid))
			}
			if _, err := hex.DecodeString(sid); err != nil {
				return nil, fmt.Errorf("reality shortId must be valid hex: %w", err)
			}
		}
	}

	return &ParsedVlessURI{
		UUID:        uuid,
		Host:        host,
		Port:        port,
		Security:    sec,
		Network:     netType,
		SNI:         sni,
		PublicKey:   pbk,
		ShortID:     sid,
		Fingerprint: strings.TrimSpace(q.Get("fp")),
		Flow:        strings.TrimSpace(q.Get("flow")),
		Remarks:     strings.TrimSpace(u.Fragment),
	}, nil
}

// ValidateXrayJSON validates an Xray-core / V2Fly JSON configuration payload.
func ValidateXrayJSON(data []byte) ValidationReport {
	report := ValidationReport{Valid: true, Engine: string(EngineXray)}
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		report.Valid = false
		report.Errors = append(report.Errors, fmt.Sprintf("invalid JSON: %v", err))
		return report
	}

	rawOutbounds, ok := root["outbounds"].([]any)
	if !ok || len(rawOutbounds) == 0 {
		report.Valid = false
		report.Errors = append(report.Errors, "missing or empty 'outbounds' array")
		return report
	}

	seenTags := make(map[string]bool)
	for i, item := range rawOutbounds {
		ob, ok := item.(map[string]any)
		if !ok {
			report.Valid = false
			report.Errors = append(report.Errors, fmt.Sprintf("outbound[%d] is not a JSON object", i))
			continue
		}
		proto, _ := ob["protocol"].(string)
		tag, _ := ob["tag"].(string)
		if strings.TrimSpace(proto) == "" {
			report.Valid = false
			report.Errors = append(report.Errors, fmt.Sprintf("outbound[%d] missing 'protocol'", i))
			continue
		}
		if tag != "" {
			if seenTags[tag] {
				report.Warnings = append(report.Warnings, fmt.Sprintf("duplicate outbound tag %q", tag))
			}
			seenTags[tag] = true
		}

		summary := OutboundSummary{Tag: tag, Protocol: strings.ToLower(proto)}
		if stream, ok := ob["streamSettings"].(map[string]any); ok {
			summary.Network, _ = stream["network"].(string)
			summary.Security, _ = stream["security"].(string)
			if tlsObj, ok := stream["tlsSettings"].(map[string]any); ok {
				summary.SNI, _ = tlsObj["serverName"].(string)
			}
			if realityObj, ok := stream["realitySettings"].(map[string]any); ok {
				summary.SNI, _ = realityObj["serverName"].(string)
				pbk, _ := realityObj["publicKey"].(string)
				if strings.TrimSpace(pbk) == "" {
					report.Valid = false
					report.Errors = append(report.Errors, fmt.Sprintf("outbound[%d] realitySettings missing publicKey", i))
				}
			}
		}
		report.Outbounds = append(report.Outbounds, summary)
	}

	if _, hasInbounds := root["inbounds"]; !hasInbounds {
		report.Warnings = append(report.Warnings, "no 'inbounds' defined (local SOCKS/HTTP listener expected)")
	}
	return report
}

// VerifyJniLibs audits the bundled Go native shared libraries inside jniLibsDir.
func VerifyJniLibs(jniLibsDir string, computeHashes bool) []BinaryCheckResult {
	var results []BinaryCheckResult
	for _, spec := range DefaultCoreSpecs {
		for _, abi := range spec.ABIs {
			fullPath := filepath.Join(jniLibsDir, abi, spec.FileName)
			res := BinaryCheckResult{
				Engine: spec.Engine,
				ABI:    abi,
				Path:   fullPath,
			}
			info, err := os.Stat(fullPath)
			if err != nil {
				res.Exists = false
				res.ErrText = err.Error()
				results = append(results, res)
				continue
			}
			res.Exists = true
			res.SizeMB = float64(info.Size()) / (1024.0 * 1024.0)
			if computeHashes {
				if h, err := fileSHA256(fullPath); err == nil {
					res.SHA256 = h
				} else {
					res.ErrText = err.Error()
				}
			}
			results = append(results, res)
		}
	}
	return results
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func main() {
	configPath := flag.String("config", "", "Path to Xray/V2Fly JSON config to validate")
	vlessURI := flag.String("vless", "", "VLESS URI to parse and validate")
	jniDir := flag.String("jnilibs", "", "Path to Android app/src/main/jniLibs directory to audit")
	withHash := flag.Bool("sha256", false, "Compute SHA-256 hashes when auditing jniLibs")
	flag.Parse()

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")

	switch {
	case *configPath != "":
		raw, err := os.ReadFile(*configPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error reading config: %v\n", err)
			os.Exit(1)
		}
		rep := ValidateXrayJSON(raw)
		_ = enc.Encode(rep)
		if !rep.Valid {
			os.Exit(2)
		}
	case *vlessURI != "":
		parsed, err := ParseVlessURI(*vlessURI)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid vless URI: %v\n", err)
			os.Exit(2)
		}
		_ = enc.Encode(parsed)
	case *jniDir != "":
		res := VerifyJniLibs(*jniDir, *withHash)
		_ = enc.Encode(res)
	default:
		fmt.Println("KeepConnect Pro — Go Native Core Validator")
		flag.Usage()
	}
}
