package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

type Telemetry struct {
	ProbeID          string `json:"probe_id"`
	Transport        string `json:"transport"`
	AttemptIndex     int    `json:"attempt_index"`
	RstAfterBytes    int    `json:"rst_after_bytes"`
	RstAfterMs       int    `json:"rst_after_ms"`
	ServerHelloSeen  bool   `json:"server_hello_seen"`
	ClientHelloBytes int    `json:"client_hello_bytes"`
	SNIPresent       bool   `json:"sni_present"`
	HTTPStatus       int    `json:"http_status"`
	Timeout          bool   `json:"timeout"`
	ErrorType        string `json:"error_type"`
	Success          bool   `json:"success"`
}

type Evasion struct {
	Mode          string `json:"mode"`
	SplitPosition int    `json:"split_position"`
	TTLFakePacket int    `json:"ttl_fake_packet"`
	TLSRec        string `json:"tlsrec"`
}

type Decision struct {
	VPNTransport string  `json:"vpn_transport"`
	Evasion      Evasion `json:"evasion"`
	Reasoning    string  `json:"reasoning"`
	Confidence   float64 `json:"confidence"`
}

const systemPrompt = `You are a network strategy engine for a DPI-evasion tunnel.
You receive structured telemetry from probe attempts and must choose the next strategy.
Each probe includes "success": true if that transport's traffic survived DPI (even if HTTP status was not 101).
If multiple transports have success=true, prefer the one matching previously successful strategies on this network; otherwise prefer the fastest successful one.
If previously successful strategies on this network are provided, prefer consistency with them unless the current telemetry clearly contradicts their assumptions.
Respond ONLY with a single JSON object matching this exact schema. No prose. No markdown fences.

{
  "vpn_transport": "tls_tunnel" | "wstunnel" | "dnstunnel",
  "evasion": {
    "mode": "none" | "split" | "disorder" | "split_disorder",
    "split_position": integer 1-10,
    "ttl_fake_packet": integer 1-10,
    "tlsrec": "off" | "1+s" | "s"
  },
  "reasoning": "one short sentence explaining the diagnosis",
  "confidence": float between 0.0 and 1.0
}`

func buildPrompt(t []Telemetry, memory []StoredStrategy) string {
	b, _ := json.MarshalIndent(t, "", "  ")
	var sb strings.Builder
	sb.WriteString("Probe telemetry:\n")
	sb.Write(b)
	if len(memory) > 0 {
		sb.WriteString("\n\nPreviously successful strategies on this network (most recent first):\n")
		for i, m := range memory {
			sb.WriteString(fmt.Sprintf("%d. %s\n   reasoning: %s\n", i+1, m.DecisionJSON, m.Reasoning))
		}
		sb.WriteString("\nPrefer strategies that worked before on this network unless current telemetry clearly contradicts them.")
	} else {
		sb.WriteString("\n\n(No prior history on this network — make your best guess from telemetry.)")
	}
	sb.WriteString("\n\nChoose the next strategy.")
	return sb.String()
}

type ollamaReq struct {
	Model   string         `json:"model"`
	Prompt  string         `json:"prompt"`
	System  string         `json:"system"`
	Stream  bool           `json:"stream"`
	Format  string         `json:"format"`
	Think   bool           `json:"think"`
	Options map[string]any `json:"options"`
}

type ollamaResp struct {
	Response string `json:"response"`
}

func ollamaBaseURL() string {
	v := os.Getenv("OLLAMA_HOST")
	if v == "" {
		return "http://localhost:11434"
	}
	if !strings.HasPrefix(v, "http") {
		v = "http://" + v
	}
	return strings.TrimRight(v, "/")
}

func ollamaModel() string {
	if v := os.Getenv("OLLAMA_MODEL"); v != "" {
		return v
	}
	return "qwen2.5:0.5b"
}

func callOllama(ctx context.Context, baseURL, model, prompt string) (string, error) {
	body, _ := json.Marshal(ollamaReq{
		Model:  model,
		Prompt: prompt,
		System: systemPrompt,
		Stream: false,
		Format: "json",
		Think:  false,
		Options: map[string]any{
			"temperature": 0.2,
			"num_predict": 300,
		},
	})
	req, err := http.NewRequestWithContext(ctx, "POST",
		baseURL+"/api/generate", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("ollama HTTP %d: %s", resp.StatusCode, string(raw))
	}
	var or ollamaResp
	if err := json.Unmarshal(raw, &or); err != nil {
		return "", fmt.Errorf("decode ollama response: %w: %s", err, string(raw))
	}
	return or.Response, nil
}

var (
	allowedTransports = map[string]bool{"tls_tunnel": true, "wstunnel": true, "dnstunnel": true}
	allowedModes      = map[string]bool{"none": true, "split": true, "disorder": true, "split_disorder": true}
	allowedTLSRec     = map[string]bool{"off": true, "1+s": true, "s": true}
)

func validateDecision(d Decision) error {
	if !allowedTransports[d.VPNTransport] {
		return fmt.Errorf("unknown transport %q", d.VPNTransport)
	}
	if !allowedModes[d.Evasion.Mode] {
		return fmt.Errorf("unknown evasion mode %q", d.Evasion.Mode)
	}
	if !allowedTLSRec[d.Evasion.TLSRec] {
		return fmt.Errorf("unknown tlsrec %q", d.Evasion.TLSRec)
	}
	if d.Evasion.SplitPosition < 1 || d.Evasion.SplitPosition > 10 {
		return fmt.Errorf("split_position out of range: %d", d.Evasion.SplitPosition)
	}
	if d.Evasion.TTLFakePacket < 1 || d.Evasion.TTLFakePacket > 10 {
		return fmt.Errorf("ttl_fake_packet out of range: %d", d.Evasion.TTLFakePacket)
	}
	if d.Confidence < 0 || d.Confidence > 1 {
		return fmt.Errorf("confidence out of range: %f", d.Confidence)
	}
	return nil
}

func fallbackDecision() Decision {
	return Decision{
		VPNTransport: "tls_tunnel",
		Evasion: Evasion{
			Mode:          "split_disorder",
			SplitPosition: 2,
			TTLFakePacket: 3,
			TLSRec:        "1+s",
		},
		Reasoning:  "deterministic fallback: RST-after-ClientHello pattern",
		Confidence: 0.5,
	}
}

func pretty(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

func inferOutcome(d Decision, telemetry []Telemetry) string {
	anySuccess := false
	for _, t := range telemetry {
		if t.Success {
			anySuccess = true
			break
		}
	}
	if !anySuccess {
		return "network-down"
	}
	for _, t := range telemetry {
		if t.Transport == d.VPNTransport && t.Success {
			return "success"
		}
	}
	return "failure"
}

func run(db *sql.DB) {
	baseURL := ollamaBaseURL()
	model := ollamaModel()
	fp := networkFingerprint()
	fmt.Fprintf(os.Stderr, "[info] ollama=%s model=%s fingerprint=%s\n", baseURL, model, fp)

	memory, err := loadRecentSuccesses(db, fp, 3)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[warn] load memory: %v\n", err)
	}
	fmt.Fprintf(os.Stderr, "[memory] %d prior successful strategies for this network\n", len(memory))

	telemetry := probeReal()
	fmt.Fprintf(os.Stderr, "[telemetry]\n%s\n", pretty(telemetry))

	prompt := buildPrompt(telemetry, memory)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	start := time.Now()
	raw, err := callOllama(ctx, baseURL, model, prompt)
	llmMs := time.Since(start).Milliseconds()

	var d Decision
	path := "fallback"
	if err != nil {
		fmt.Fprintf(os.Stderr, "[warn] LLM unavailable: %v\n", err)
		d = fallbackDecision()
	} else if uerr := json.Unmarshal([]byte(raw), &d); uerr != nil {
		fmt.Fprintf(os.Stderr, "[warn] non-JSON from model: %v\nraw: %s\n", uerr, raw)
		d = fallbackDecision()
	} else if verr := validateDecision(d); verr != nil {
		fmt.Fprintf(os.Stderr, "[warn] invalid decision: %v\n", verr)
		d = fallbackDecision()
	} else {
		path = "llm"
	}

	outcome := inferOutcome(d, telemetry)

	if path == "llm" && outcome != "network-down" {
		if err := saveDecision(db, fp, d, telemetry, outcome); err != nil {
			fmt.Fprintf(os.Stderr, "[warn] save decision: %v\n", err)
		}
	}

	fmt.Printf("[%s %dms] outcome=%s\n%s\n", strings.ToUpper(path), llmMs, outcome, pretty(d))
}

func main() {
	showMemory := flag.Bool("show-memory", false, "show strategy history and exit")
	clearMemory := flag.Bool("clear-memory", false, "clear strategy database and exit")
	flag.Parse()

	db, err := openDB()
	if err != nil {
		fmt.Fprintf(os.Stderr, "open db: %v\n", err)
		os.Exit(1)
	}
	defer db.Close()

	if *clearMemory {
		if _, err := db.Exec("DELETE FROM strategies"); err != nil {
			fmt.Fprintf(os.Stderr, "clear: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("memory cleared")
		return
	}
	if *showMemory {
		if err := printHistory(db); err != nil {
			fmt.Fprintf(os.Stderr, "history: %v\n", err)
			os.Exit(1)
		}
		return
	}

	run(db)
}

