<!-- header:start -->
<div align="center">

<img src="./assets/banner.svg" alt="SS7 Armor" width="100%">

<a href="#-quick-start"><img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=20&pause=1000&color=ff0044&center=true&vCenter=true&width=640&lines=Bulletproof+signaling+rules;Zero+telecom+expertise+needed;From+profile+to+production" alt="Bulletproof signaling rules · Zero telecom expertise needed · From profile to production"></a>

<a href="LICENSE"><img src="https://img.shields.io/github/license/ajendras/ss7armor?style=for-the-badge&color=0a0a0a" alt="License"></a>
<img src="https://img.shields.io/badge/Go-0a0a0a?style=for-the-badge&logo=go&logoColor=white" alt="Go">
<a href="https://github.com/ajendras/ss7armor/stargazers"><img src="https://img.shields.io/github/stars/ajendras/ss7armor?style=for-the-badge&logo=github&color=ff0044" alt="Stars"></a>
<a href="https://github.com/ajendras/ss7armor/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/ajendras/ss7armor/ci.yml?style=for-the-badge&label=CI" alt="CI"></a>
<img src="https://img.shields.io/github/last-commit/ajendras/ss7armor?style=for-the-badge&color=0a0a0a" alt="Last commit">
<a href="CONTRIBUTING.md"><img src="https://img.shields.io/badge/PRs-welcome-22c55e?style=for-the-badge" alt="PRs welcome"></a>

**Generates, validates and explains SS7 firewall configs to defend mobile networks from signaling attacks**

[✨ Features](#-features) • [⚡ Quick start](#-quick-start) • [🧰 Usage](#-usage) • [🧩 Architecture](#-architecture) • [📍 Roadmap](#-roadmap) • [🤝 Contributing](#-contributing)

</div>
<!-- header:end -->

## ✨ Why SS7 Armor?

Mobile operators and security teams waste weeks writing SS7 firewall rules because the protocol is arcane and vendor docs conflict. SS7 Armor closes the gap with a simple CLI that turns high-level protection goals into vendor-ready configs, complete with validation, plain-English explanations, and safe lab scenarios. Perfect for engineers and researchers who want to harden networks fast.

- **Profile-driven generation** — instantly produce complete rule sets from `basic`, `strict` or `paranoid` protection levels
- **Attack-aware validation** — scores configs against the embedded catalog of 18 real SS7 attack vectors and lists remaining gaps
- **Human-readable explanations** — every MAP/TCAP rule is turned into plain English with risk context and related attacks
- **Multi-vendor & lab support** — exports ready-to-load configs for Osmocom, Open5GS, Tekelec and generic stacks, plus isolated Docker labs for safe testing

## 🎬 Demo

<p align="center"><img src="./assets/demo.svg" alt="SS7 Armor demo" width="760"></p>

## 🚀 Features

<table>
<tr>
<td>
🔨 <b>Profile Generator</b><br>
Turns protection levels into complete firewall rule sets
</td>
<td>
✅ <b>Config Validator</b><br>
Scans rules against 18 known SS7 attack vectors and flags gaps
</td>
<td>
📝 <b>Rule Explainer</b><br>
Converts every MAP/TCAP filter into plain English with risk context
</td>
</tr>
<tr>
<td>
🧪 <b>Lab Builder</b><br>
Emits docker-compose + scripts that spin up an isolated SS7 test network
</td>
<td>
🪄 <b>Interactive Wizard</b><br>
Asks simple questions then assembles a custom config tailored to your network
</td>
<td>
📤 <b>Multi-Vendor Export</b><br>
Outputs ready-to-load configs for Osmocom, Open5GS, Tekelec and generic
</td>
</tr>
<tr>
<td>
📊 <b>Risk Reporter</b><br>
Scores your current config and lists the top 5 attacks it still permits
</td>
</tr>
</table>

## 📦 Installation

**Requirements**

- Go 1.21+
- (Optional) Docker + `docker compose` for the lab builder

```bash
go install github.com/ajendras/ss7armor@latest
```

Verify installation:

```bash
ss7armor version
```

## ⚡ Quick start

Generate a strict Osmocom config in one command:

```bash
ss7armor generate --profile strict --vendor osmo > firewall.yaml
```

Validate it:

```bash
ss7armor validate firewall.yaml
```

Or launch the interactive wizard:

```bash
ss7armor wizard
```

## 🧰 Usage

**Generate a paranoid profile for Open5GS**

```bash
ss7armor generate --profile paranoid --vendor open5gs --output json
```

**Explain a config file (or the built-in strict profile)**

```bash
ss7armor explain firewall.yaml
# or with no argument to see the default strict profile
ss7armor explain
```

**Validate from stdin (useful in CI)**

```bash
cat firewall.yaml | ss7armor validate --output yaml
```

<details><summary>Advanced: custom verbose output and risk scoring</summary>

```bash
ss7armor generate --profile strict --vendor generic --output text -v | tee config.txt
ss7armor validate config.txt --output json -v
```

The validator returns a risk score (0-100). A score > 50 exits with code 1, making it ideal for CI gates.

</details>

<details><summary>Lab environment for safe testing</summary>

```bash
# (lab subcommand will be added shortly; for now use the package directly)
go run -c github.com/ajendras/ss7armor/internal/lab
```

The generated `docker-compose.yml` spins up an Osmocom STP, mocked HLR and attacker node so you can replay attacks against the exact rules you just generated.

</details>

## 🔧 Configuration

| Option       | Default   | Description |
|--------------|-----------|-------------|
| `--profile`  | `strict`  | Protection level: `basic`, `strict` or `paranoid` (see `config.Profile*` constants) |
| `--vendor`   | `osmo`    | Target platform: `osmo`/`osmocom`, `open5gs`, `tekelec`, `generic`/`iptables` |
| `--output`   | `text`    | Render format: `text`, `yaml` or `json` (inherited by all subcommands) |
| `--verbose`, `-v` | `false` | Enable detailed logging to stderr |

These flags are defined in `internal/cli/root.go` and `internal/cli/generate.go`.

## 🧩 Architecture

```mermaid
graph TD
    CLI[CLI Commands<br>generate/validate/explain/wizard] --> Root[rootCmd<br>persistent flags]
    Root --> GenCmd[generateCmd]
    Root --> ValCmd[validateCmd]
    Root --> ExpCmd[explainCmd]
    Root --> WizCmd[wizardCmd]

    GenCmd --> Generator[config.NewGenerator<br>.Generate(profile)]
    Generator --> Rules[ss7.Rule + constants]
    Generator --> Attacks[ss7.KnownAttacks]

    ValCmd --> Validator[config.Validate<br>returns Report]
    Validator --> Attacks

    ExpCmd --> Explainer[explain.Explain<br>plain-English + attacksMitigatedBy]
    Explainer --> Attacks

    WizCmd --> Survey[survey questions] --> mapToProfile
    WizCmd --> Generator

    Generator --> Renderer[output.Render<br>vendor-specific]
    Renderer --> Osmocom[Osmocom YAML]
    Renderer --> Open5GS[Open5GS JSON]
    Renderer --> Tekelec[Tekelec policy script]
    Renderer --> Generic[Human-readable table]

    subgraph "Internal Packages"
    Generator
    Validator
    Explainer
    Renderer
    Lab[lab.Builder<br>docker-compose + stubs]
    end
```

All business logic lives in `internal/` packages. High-level protection profiles are turned into concrete `ss7.Rule` slices, then handed to a validator that cross-references the static attack catalog or a renderer that emits vendor-specific syntax. The lab builder reuses the same generator to produce realistic test environments.

## 📁 Project structure

```text
.
├── cmd/ss7armor/main.go              # Calls cli.Execute()
├── internal/
│   ├── cli/
│   │   ├── root.go                   # Root command + --output, --verbose flags
│   │   ├── generate.go               # generate subcommand + profile/vendor validation
│   │   ├── validate.go               # validate subcommand + renderValidationReport
│   │   ├── explain.go                # explain subcommand + ruleID helper
│   │   └── wizard.go                 # Interactive survey + mapToProfile
│   ├── config/
│   │   ├── generator.go              # NewGenerator, Generate, Load, Profile* constants
│   │   └── validator.go              # Validate returns Report, ruleCoversAttack heuristic
│   ├── ss7/
│   │   ├── rules.go                  # Rule struct, MAP_* opcode constants, OpCodeAny
│   │   └── attacks.go                # KnownAttacks(), Attack catalog (18 vectors)
│   ├── output/
│   │   └── renderer.go               # Render, renderOsmocom, renderOpen5GS, renderTekelec, renderGeneric
│   ├── explain/
│   │   └── explainer.go              # Explain, attacksMitigatedBy, opcodeFriendlyName
│   └── lab/
│       └── builder.go                # NewBuilder, Build, WriteToDisk, docker-compose templates
├── go.mod                            # Cobra, Viper, survey, testify, yaml
└── ...
```

## 🧪 Testing

```bash
go test ./...
```

The test suite (powered by `testify`) covers profile-to-rule conversion for `basic`/`strict`/`paranoid`, validation scoring against the full attack catalog, explainer output consistency, renderer output for every supported vendor, and round-trip YAML/JSON handling.

## 📍 Roadmap

<!-- roadmap:start -->
- [x] **v0.1.0** — first release: Profile Generator, Config Validator, Rule Explainer, Lab Builder
- [ ] Support Diameter (4G/5G) rule generation as a new --protocol flag
- [ ] Parse live tcpdump SS7 captures and auto-suggest missing rules
- [ ] Add export targets for Ericsson MSC and Huawei U2000 formats
- [ ] Embed a tiny rule recommendation engine based on network size answers
- [ ] Implement plugin interface so users can load custom attack definitions
- [ ] Generate Ansible playbooks that push configs to remote STPs
- [ ] Add a lightweight TUI dashboard showing real-time rule hit statistics
- [ ] Include GSMA FS.11 / FS.19 checklist as a validation profile
- [ ] Create a GitHub Action that validates SS7 configs on every PR
- [ ] Add simulated attack replay inside the lab environment for training
- [ ] Publish a library package so other Go tools can import the rule engine
- [ ] Support configuration diffing between two firewall files

> 🤖 This roadmap is worked through continuously — ideas and PRs welcome!
<!-- roadmap:end -->

## 🤝 Contributing

We welcome contributions! Please read our [CONTRIBUTING.md](CONTRIBUTING.md) and adhere to the [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Good-first-issue PRs are tagged and make excellent starting points. Feel free to open issues or PRs at [github.com/ajendras/ss7armor](https://github.com/ajendras/ss7armor).

## 📄 License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.

<!-- footer:start -->
<div align="center">

### ⭐ Star history

<a href="https://star-history.com/#ajendras/ss7armor&Date"><img src="https://api.star-history.com/svg?repos=ajendras/ss7armor&type=Date" alt="Star history" width="600"></a>

If **SS7 Armor** saves you time, a ⭐ helps others find it.

Made with ❤️ by [Ajendra](https://ajendra.info)

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0a0a0a,100:ff0044&height=120&section=footer" width="100%" alt="">

</div>
<!-- footer:end -->
