package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const dbPath = "strategies.db"

type StoredStrategy struct {
	ID            int64     `json:"id"`
	Fingerprint   string    `json:"fingerprint"`
	DecisionJSON  string    `json:"decision_json"`
	Reasoning     string    `json:"reasoning"`
	Confidence    float64   `json:"confidence"`
	TelemetryJSON string    `json:"telemetry_json"`
	Outcome       string    `json:"outcome"`
	CreatedAt     time.Time `json:"created_at"`
}

func openDB() (*sql.DB, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, err
	}
	schema := `
	CREATE TABLE IF NOT EXISTS strategies (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		fingerprint TEXT NOT NULL,
		decision_json TEXT NOT NULL,
		reasoning TEXT,
		confidence REAL,
		telemetry_json TEXT NOT NULL,
		outcome TEXT NOT NULL DEFAULT 'pending',
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	);
	CREATE INDEX IF NOT EXISTS idx_fp_outcome ON strategies(fingerprint, outcome, created_at DESC);
	`
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// networkFingerprint identifies the current network environment so strategies
// are scoped per network. Uses default gateway + outbound IP + hostname
// fallback. No root required.
func networkFingerprint() string {
	var parts []string
	if gw := defaultGatewayLinux(); gw != "" {
		parts = append(parts, "gw:"+gw)
	}
	if conn, err := net.Dial("udp", "8.8.8.8:80"); err == nil {
		if la, ok := conn.LocalAddr().(*net.UDPAddr); ok {
			parts = append(parts, "ip:"+la.IP.String())
		}
		conn.Close()
	}
	if len(parts) == 0 {
		if h, err := os.Hostname(); err == nil {
			parts = append(parts, "host:"+h)
		}
	}
	joined := strings.Join(parts, "|")
	sum := sha256.Sum256([]byte(joined))
	return hex.EncodeToString(sum[:8])
}

func defaultGatewayLinux() string {
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n")[1:] {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[1] != "00000000" {
			continue
		}
		gwHex := fields[2]
		if len(gwHex) != 8 {
			continue
		}
		var b [4]byte
		for i := 0; i < 4; i++ {
			var v byte
			fmt.Sscanf(gwHex[i*2:i*2+2], "%02x", &v)
			b[3-i] = v
		}
		return net.IP(b[:]).String()
	}
	return ""
}

func saveDecision(db *sql.DB, fp string, d Decision, telemetry []Telemetry, outcome string) error {
	dj, _ := json.Marshal(d)
	tj, _ := json.Marshal(telemetry)
	_, err := db.Exec(
		`INSERT INTO strategies (fingerprint, decision_json, reasoning, confidence, telemetry_json, outcome)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		fp, string(dj), d.Reasoning, d.Confidence, string(tj), outcome,
	)
	return err
}

func loadRecentSuccesses(db *sql.DB, fp string, limit int) ([]StoredStrategy, error) {
	rows, err := db.Query(
		`SELECT id, fingerprint, decision_json, reasoning, confidence, telemetry_json, outcome, created_at
		 FROM strategies
		 WHERE fingerprint = ? AND outcome = 'success'
		 ORDER BY created_at DESC
		 LIMIT ?`,
		fp, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []StoredStrategy
	for rows.Next() {
		var s StoredStrategy
		if err := rows.Scan(&s.ID, &s.Fingerprint, &s.DecisionJSON, &s.Reasoning,
			&s.Confidence, &s.TelemetryJSON, &s.Outcome, &s.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func printHistory(db *sql.DB) error {
	rows, err := db.Query(
		`SELECT id, fingerprint, decision_json, outcome, created_at
		 FROM strategies ORDER BY id DESC LIMIT 20`)
	if err != nil {
		return err
	}
	defer rows.Close()
	fmt.Println("Strategy history (most recent first):")
	count := 0
	for rows.Next() {
		count++
		var id int64
		var fp, dj, outcome string
		var ts time.Time
		rows.Scan(&id, &fp, &dj, &outcome, &ts)
		fmt.Printf("[%d] fp=%s outcome=%-11s ts=%s\n", id, fp, outcome, ts.Format("2006-01-02 15:04:05"))
		fmt.Printf("    %s\n", dj)
	}
	if count == 0 {
		fmt.Println("(empty — no decisions recorded yet)")
	}
	return nil
}
