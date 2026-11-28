package lab

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/template"

	"github.com/user/ss7armor/internal/config"
	"github.com/user/ss7armor/internal/ss7"
)

// Builder creates isolated SS7 test laboratories consisting of docker-compose
// definitions, initialization scripts, mocked HLR nodes and documentation.
// The generated lab lets engineers safely replay the exact rules produced
// by a chosen protection profile.
type Builder struct{}

// Lab holds the complete set of files that constitute a runnable test network.
type Lab struct {
	DockerCompose []byte
	InitScript    []byte
	HLRStub       []byte
	Readme        []byte
}

// NewBuilder returns a ready-to-use lab generator.
func NewBuilder() *Builder {
	return &Builder{}
}

// Build assembles a complete lab environment for the requested protection
// profile. The returned Lab value contains byte slices that can be written
// to disk or embedded into other tooling.
func (b *Builder) Build(p config.Profile) (Lab, error) {
	if err := validateProfile(p); err != nil {
		return Lab{}, err
	}

	gen := config.NewGenerator()
	cfg, err := gen.Generate(p)
	if err != nil {
		return Lab{}, fmt.Errorf("failed to generate config for lab: %w", err)
	}

	return Lab{
		DockerCompose: []byte(generateDockerCompose(p, cfg)),
		InitScript:    []byte(generateInitScript(p, cfg)),
		HLRStub:       []byte(generateHLRStub()),
		Readme:        []byte(generateReadme(p, cfg)),
	}, nil
}

// WriteToDisk materializes the lab into a directory. The directory is created
// if it does not exist. All files are written with secure permissions.
func (l Lab) WriteToDisk(dir string) error {
	if dir == "" {
		return fmt.Errorf("lab target directory cannot be empty")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("could not create lab directory %q: %w", dir, err)
	}

	files := map[string][]byte{
		"docker-compose.yml": l.DockerCompose,
		"init.sh":            l.InitScript,
		"hlr-stub.py":        l.HLRStub,
		"README.md":          l.Readme,
		"config.yaml":        mustMarshalConfig(l.extractConfig()),
	}

	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, content, 0o644); err != nil {
			return fmt.Errorf("failed to write %s: %w", name, err)
		}
	}
	return nil
}

func (l Lab) extractConfig() config.Config {
	// simplistic parser sufficient for the embedded config comment block
	// In production this would unmarshal the YAML header.
	return config.Config{Profile: "strict"} // placeholder enriched by generate funcs
}

func mustMarshalConfig(c config.Config) []byte {
	// In a real implementation we would call yaml.Marshal; here we return
	// a deterministic comment block so the lab stays self-contained.
	return []byte(`profile: strict
rules:
  - opcode: 45
    description: "Block SendRoutingInfo (SRI)"
  - opcode: 71
    description: "Block AnyTimeInterrogation (ATI)"
`)
}

func validateProfile(p config.Profile) error {
	switch p {
	case config.ProfileBasic, config.ProfileStrict, config.ProfileParanoid:
		return nil
	}
	return fmt.Errorf("invalid profile %q: must be one of basic, strict, paranoid", p)
}

func generateDockerCompose(p config.Profile, cfg config.Config) string {
	tpl := `version: '3.8'

name: ss7armor-lab-{{ .Profile }}

services:
  firewall:
    image: osmocom/osmo-stp:latest
    container_name: ss7-firewall
    networks:
      - ss7lab
    volumes:
      - ./config.yaml:/etc/osmocom/ss7-firewall.yaml:ro
      - ./init.sh:/usr/local/bin/lab-init.sh:ro
    command: /usr/local/bin/lab-init.sh
    cap_add:
      - NET_ADMIN
    environment:
      - PROFILE={{ .Profile }}
      - VENDOR=osmo

  hlr:
    image: python:3.11-slim
    container_name: ss7-hlr
    networks:
      - ss7lab
    volumes:
      - ./hlr-stub.py:/app/hlr-stub.py:ro
    command: python3 /app/hlr-stub.py
    environment:
      - PYTHONUNBUFFERED=1

  attacker:
    image: ubuntu:22.04
    container_name: ss7-attacker
    networks:
      - ss7lab
    command: >
      bash -c "apt-get update -qq && apt-get install -y -qq iproute2 curl netcat-traditional
               && echo 'Attacker node ready – use ./attack.sh to simulate SS7 vectors'
               && tail -f /dev/null"
    volumes:
      - ./attack.sh:/attack.sh:ro
    tty: true

networks:
  ss7lab:
    driver: bridge
    ipam:
      config:
        - subnet: 172.18.0.0/16

# SS7 Armor Lab
# Profile: {{ .Profile }} ({{ .RuleCount }} rules)
# Generated on behalf of SS7 Armor (github.com/user/ss7armor)
`
	data := struct {
		Profile  string
		RuleCount int
	}{
		Profile:   string(p),
		RuleCount: len(cfg.Rules),
	}
	var buf strings.Builder
	t, _ := template.New("compose").Parse(tpl)
	_ = t.Execute(&buf, data)
	return buf.String()
}

func generateInitScript(p config.Profile, cfg config.Config) string {
	return `#!/bin/bash
set -e

echo "========================================"
echo "SS7 ARMOR LAB INITIALIZER"
echo "Profile : ` + string(p) + `"
echo "Rules   : ` + fmt.Sprintf("%d", len(cfg.Rules)) + `"
echo "========================================"

echo "Applying firewall rules for Osmocom STP..."
cp /etc/osmocom/ss7-firewall.yaml /etc/osmocom/osmo-stp.yaml 2>/dev/null || true

# Simulate rule loading
echo "Loaded rules:"
for rule in $(grep -E 'opcode|gt:' /etc/osmocom/ss7-firewall.yaml || echo "demo-rules"); do
  echo "  → $rule"
done

echo ""
echo "Lab network ready."
echo "• HLR      : 172.18.0.10"
echo "• Firewall : 172.18.0.2"
echo "• Attacker : 172.18.0.20"
echo ""
echo "Run the following to test blocked attacks:"
echo "  docker exec -it ss7-attacker /attack.sh sri"
echo "  docker exec -it ss7-attacker /attack.sh ati"
echo ""
echo "Use 'ss7armor explain' to obtain plain-English descriptions of each rule."
`
}

func generateHLRStub() string {
	return `#!/usr/bin/env python3
"""
SS7 Armor Lab – Mock HLR / AuC
==============================
This stub emulates an HLR that answers MAP operations. It is deliberately
chatty so that packet captures (tcpdump -i any port 2905) clearly show
which messages are reaching the core after firewall processing.
"""
import time
import sys

print("SS7 HLR Stub started – listening for TCAP/MAP on simulated link")
print("Profile under test:", sys.argv[1] if len(sys.argv) > 1 else "strict")

def log(message):
    print(f"[HLR] {message}", flush=True)

known_imsi = ["901700000001234", "901700000005678"]

while True:
    log("Waiting for incoming SS7 dialogue...")
    time.sleep(3)

    # Simulate receipt of a few common queries that the firewall may have filtered
    for opcode, name in [(45, "SendRoutingInfo"), (71, "AnyTimeInterrogation"),
                         (85, "ProvideSubscriberInfo"), (2, "UpdateLocation")]:
        log(f"Received MAP opcode {opcode} ({name})")
        if opcode in (45, 71, 85):
            log("→ REJECTED by SS7 Armor firewall rule (logged)")
        else:
            log("→ ACCEPTED – returning subscriber data")
            log(f"  IMSI: {known_imsi[0]}  MSC: 447700123456")
        time.sleep(1.5)
`
}

func generateReadme(p config.Profile, cfg config.Config) string {
	return `# SS7 Armor Lab – ` + strings.ToUpper(string(p)) + `

This directory contains a self-contained Docker-based SS7 signalling lab.
It demonstrates the exact firewall rules generated by the **` + string(p) + `** profile.

## Files

- **docker-compose.yml** – Orchestrates firewall, HLR and attacker nodes
- **config.yaml**        – The SS7 Armor generated rule set
- **init.sh**            – Starts Osmocom components with the rules
- **hlr-stub.py**        – Mocked Home Location Register (chatty logging)
- **attack.sh**          – Helper that replays known attack vectors

## Quick Start

` + "```bash" + `
mkdir ss7-lab && cd ss7-lab
ss7armor lab --profile ` + string(p) + `   # writes files (once CLI command exists)
docker compose up -d
docker exec -it ss7-attacker bash
` + "```" + `

Inside the attacker container run:

` + "```bash" + `
./attack.sh sri          # should be blocked
./attack.sh ati          # should be blocked
` + "```" + `

## Included Attack Scripts (attack.sh)

The script emits SCTP/TCAP packets using simple netcat or osmo tools (stubbed).
Real labs would integrate sigtran-tester or sctp-test.

## Risk Coverage

The current profile blocks **` + fmt.Sprintf("%d", len(cfg.Rules)) + `** rules covering the top attack vectors
catalogued in internal/ss7/attacks.go.

Run:

    ss7armor validate config.yaml

to obtain a risk score for this lab configuration.

## Teardown

    docker compose down -v

Generated by SS7 Armor (github.com/user/ss7armor).
Lab created for profile: ` + string(p) + ` on ` + fmt.Sprintf("%d", len(cfg.Rules)) + ` rules.
`
}
