# AgentShield for VS Code, Cursor & Windsurf 🛡️

[![Open VSX](https://img.shields.io/badge/Open_VSX-ritualdev--lab-blue.svg?style=for-the-badge&logo=visualstudiocode)](https://open-vsx.org/extension/ritualdev-lab/agentshield-defense)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](https://opensource.org/licenses/MIT)
[![Trust Center](https://img.shields.io/badge/Trust-SIG%20Lite%20%2F%20SOC%202-00F59B?style=for-the-badge)](https://ritualdev.in/trust)
[![Playground](https://img.shields.io/badge/Playground-Live%20Demo-00D4FF?style=for-the-badge)](https://ritualdev.in/playground)

> **Canonical RitualDev-Lab IDE Extension**: Secret scanning, surrogate redaction (**AgentShield**), SQL mutation approval drawer (**DBShield**), and MCP context compactor status (**SkillPrism**) for VS Code, Cursor, Windsurf, GitHub Copilot, and Claude Code.

- **Supported Platforms & Runtimes:** VS Code `^1.85.0`, Cursor, Windsurf, and VSCodium on macOS, Linux, and Windows (`Node.js >= 20` for bundled CLI checks).
- **Install / Run Options:** Install via [Open VSX](https://open-vsx.org/extension/ritualdev-lab/agentshield-defense) (`code --install-extension ritualdev-lab.agentshield-defense`) or run the bundled CLI without installing:

```bash
# Quick CLI scan without extension install:
npx -y @ritualdev-lab/agentshield scan .
# Expected output:
# [PASS] 0 exposed secrets detected across workspace
```

**Minimal Settings Config (`settings.json`):**

```json
{
  "agentshield.scanOnSave": true,
  "agentshield.dbshield.safetyTier": "BALANCED",
  "agentshield.airGapped": true
}
```

![AgentShield Defense IDE Demo](media/demo.gif)

### Hard Benchmarks: Before vs After

| In-Editor Security Check | Stock VS Code / Cursor / Windsurf | With `AgentShield Extension` | Measured Benefit |
| :--- | :---: | :---: | :---: |
| **Unmasked `.env` / AWS / OpenAI keys in files** | Plaintext committed or sent to chat | **Real-time squiggles + 1-click Redact** | **Immediate pre-save protection** |
| **Agent SQL mutations (`DROP` / `DELETE`)** | Runs silently in terminal | **DBShield Activity Bar approval drawer** | **1-click human approve / reject** |
| **MCP tool schema bloat & poisoning** | Uninspected huge schemas | **SkillPrism JIT compactor status (`Guard` bar)** | **Lower token burn & safer tools** |


---

## ⚡ Features

- **Unified 3-Layer Activity Bar Panels**:
  - **AgentShield OS Sandbox Profile** (`Bubblewrap` / `Seatbelt` / `AppContainer`, IMDS isolation, volatile surrogates)
  - **DBShield Mutation Approvals** (1-click human-in-the-loop SQL DDL/DML approval & rejection drawer)
  - **SkillPrism MCP Context Compactor** (JIT receipts, indirect prompt-injection guard, Redis failover status)
- **Live Status Bar Guard**: Instant indicators for `🛡️ AgentShield: Guarded`, `🔒 Sandbox`, `🌐 Net: Git Only`, and `⚡ SkillPrism: JIT Active`.
- **Real-Time Diagnostic Squiggles & 1-Click Redact**: Highlights unmasked API keys (OpenAI, Anthropic, AWS, GitHub, Stripe, Slack) and `/proc/self/environ` reads right as you or your AI agent types.
- **Unified Stack Validation**: Run `npx @ritualdev-lab/agentshield up --dry-run` or `npx @ritualdev-lab/agentshield ci --enforce` directly from the command palette.
- **100% Air-Gapped**: Runs completely locally with zero outbound telemetry (`AGENTSHIELD_AIR_GAPPED=1`).

---

## 🚀 Quickstart

1. Install from the [Open VSX Registry](https://open-vsx.org/extension/ritualdev-lab/agentshield-defense) (`ritualdev-lab.agentshield-defense`) or VS Code Marketplace.
2. Right-click inside any open file and choose **AgentShield: Scan Active File for Secret Leaks**, or use keyboard shortcuts:
   - `Ctrl+Alt+A S` (`Cmd+Alt+A S` on macOS) — Scan active file for secret leaks
   - `Ctrl+Alt+A W` (`Cmd+Alt+A W` on macOS) — Audit entire workspace
   - `Ctrl+Alt+A P` (`Cmd+Alt+A P` on macOS) — Switch active OS sandbox profile
2. Open any workspace with autonomous agents.
3. Observe the live status bar indicator in the bottom-right corner.
4. Click the status bar to run workspace audits or test hostile payloads in the [Playground](https://ritualdev.in/playground).

---

## ⚙️ Configuration

Toggle real-time scanning, status bar telemetry, or DBShield strict tier in VS Code / Cursor settings (`agentshield.*`).

## ⚖️ Comparison with Alternatives

| Capability | `agentshield-defense` | Regex-Only Secret Scanners | Manual `.env` Checks |
| :--- | :---: | :---: | :---: |
| **OS sandbox profile + status bar live alerts** | ✅ Built-in | ❌ None | ❌ None |
| **DBShield query approval sidebar** | ✅ Built-in | ❌ None | ❌ None |
| **Zero external LLM / cloud calls** | ✅ 100% local | ✅ Local | ✅ Manual |

---

## 📄 License

MIT © [RitualDev Studio](https://ritualdev.in)

---

---

## 💖 Sponsor & Support

If you find this project valuable, consider supporting our open-source development:

[![Sponsor on Dodo Payments](https://img.shields.io/badge/Sponsor_via_Dodo-Payments-8b5cf6?style=for-the-badge&logo=shield&logoColor=white)](https://checkout.dodopayments.com/buy/pdt_0NpjONGugY5QkrFDUaPva)
[![Interactive Donation Portal](https://img.shields.io/badge/Donation_Portal-Cards%20%7C%20UPI%20%7C%20Apple%20Pay-ff5964?style=for-the-badge&logo=heart&logoColor=white)](https://ritualdev.in/donate)
[![GitHub Sponsors](https://img.shields.io/badge/GitHub_Sponsors-RitualDev--Lab-ea4aaa?style=for-the-badge&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/RitualDev-Lab)

- [**⚡ 1-Click Dodo Payments Checkout**](https://checkout.dodopayments.com/buy/pdt_0NpjONGugY5QkrFDUaPva)
- [**🎁 Interactive Donation Portal**](https://ritualdev.in/donate)
- [**❤️ GitHub Sponsors**](https://github.com/sponsors/RitualDev-Lab)

---

## 🛡️ Community & Governance
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Contributing Guidelines](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)
- [Accessibility Statement](ACCESSIBILITY.md)
- [License](LICENSE)
