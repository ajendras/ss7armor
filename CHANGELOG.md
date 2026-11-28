# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-11-28

### Added

- Profile Generator — Turns protection levels (basic/strict/paranoid) into complete firewall rule sets
- Config Validator — Scans rules against a database of known SS7 attack vectors and flags gaps
- Rule Explainer — Converts every MAP/TCAP filter into plain English with risk context
- Lab Builder — Emits docker-compose + scripts that spin up an isolated SS7 test network
- Interactive Wizard — Asks simple questions then assembles a custom config tailored to your network
- Multi-Vendor Export — Outputs ready-to-load configs for Osmocom, Open5GS, Tekelec and generic iptables
- Risk Reporter — Scores your current config and lists the top 5 attacks it still permits
- One-liner Deploy — Generates and applies rules directly to a running Osmocom instance
