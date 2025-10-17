# 🔍 subenum_full — Comprehensive Subdomain Enumeration Toolkit (Go)

**subenum_full** is a modular, fast, and extensible Go-based subdomain enumeration orchestrator.  
It automates both **passive** and **active** reconnaissance using trusted open-source tools like:

- [Subfinder](https://github.com/projectdiscovery/subfinder)
- [Amass](https://github.com/owasp-amass/amass)
- [Findomain](https://github.com/Findomain/Findomain)
- [Assetfinder](https://github.com/tomnomnom/assetfinder)
- [crt.sh](https://crt.sh/)
- [httpx](https://github.com/projectdiscovery/httpx)

The tool aggregates, deduplicates, and validates subdomains, producing:
- Clean `.txt` lists for passive/active/merged/live subdomains
- A detailed Markdown report (`report.md`) suitable for penetration-testing documentation

---

## ⚙️ Features

✅ Passive and active discovery modes  
✅ Concurrent tool execution for speed  
✅ Deduplication and normalization of results  
✅ Live host detection using **httpx**  
✅ Organized outputs (TXT + Markdown report)  
✅ Human-readable final report with next-step guidance  

---

## 🧠 Legal & Ethical Use

> ⚠️ **Important:**  
> This tool is for **authorized security testing and research** only.  
> Use it only on domains you **own** or for which you have **explicit written permission**.  
> Misuse of this tool against third-party systems without consent may violate local, national, or international laws.

---

## 🧩 Installation

### 1️⃣ Prerequisites
Make sure these binaries are installed and available in your `PATH`:

```bash
sudo apt install curl jq -y

# Install Go (if not installed)
sudo apt install golang -y

# Install external enumeration tools
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/owasp-amass/amass/v4/...@latest
go install -v github.com/tomnomnom/assetfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest

# Install Findomain (binary or package)
curl -LO https://github.com/findomain/findomain/releases/latest/download/findomain-linux.zip
unzip findomain-linux.zip && sudo mv findomain /usr/local/bin/
```

Verify installations:
```bash
subfinder -h
amass -h
findomain -h
assetfinder -h
httpx -h
```

---

### 2️⃣ Build subenum_full

Clone your repo or copy the Go file, then:

```bash
go build -o subenum_full subenum_full.go
```

Confirm binary:
```bash
./subenum_full -h
```

---

## 🚀 Usage

### Basic passive (fast) scan
Runs only passive sources (crt.sh, Subfinder, Findomain, Assetfinder, Amass Passive):

```bash
./subenum_full -d example.com -o ./output -mode fast
```

### Deep (active) scan
Includes active/noisy sources like Amass Active and Subfinder Active.

```bash
./subenum_full -d example.com -o ./output -mode deep -amass-active -subfinder-active
```

### Custom options
| Flag | Description | Default |
|------|--------------|----------|
| `-d` | Target domain (required) | — |
| `-o` | Output directory | `./output` |
| `-mode` | `fast` (passive) or `deep` (active + passive) | `fast` |
| `-timeout` | Timeout per tool (seconds) | `180` |
| `-c` | Concurrency for `httpx` | `CPU cores` |
| `-httpx-timeout` | HTTP probe timeout | `10` |
| `-amass-active` | Enable Amass active enumeration | `false` |
| `-subfinder-active` | Enable Subfinder active enumeration | `false` |

---

## 📁 Output Structure

After a successful run, the `output/` directory will contain:

```
output/
├── passive_subdomains.txt         # from passive sources
├── active_subdomains.txt          # from active tools (if enabled)
├── all_discovered_subdomains.txt  # merged & deduplicated
├── allactivesubdomains.txt        # live HTTP hosts (via httpx)
├── httpx_probe_raw.txt            # raw httpx output
└── report.md                      # human-readable summary report
```

---

## 🧾 Example `report.md` Snapshot

```markdown
# Subdomain Enumeration Report

- **Target:** example.com
- **Mode:** deep
- **Generated:** 2025-10-17T12:00:00Z

## Summary

- Passive subdomains: 186
- Active subdomains: 42
- Total discovered: 228
- Live/HTTP responsive: 91

## Passive Sources
- crt.sh
- findomain
- assetfinder
- subfinder (passive)
- amass (passive)

## Active Sources
- amass (active)
- subfinder (active)

## Next Steps
1. Validate scope authorization.
2. Perform HTTP parameter fuzzing and content discovery.
3. Run vulnerability scanning (Nuclei, OWASP ZAP, etc.).
4. Record findings and remediation recommendations.
```

---

## 🧪 Recommended Recon Workflow

| Stage | Tool | Purpose |
|-------|------|----------|
| 1️⃣ Passive | subfinder, amass, findomain, assetfinder | Quick subdomain collection |
| 2️⃣ Certificate | crt.sh | Extract cert transparency data |
| 3️⃣ Active | amass -active, subfinder -active | DNS brute-forcing, permutation scans |
| 4️⃣ Validation | httpx | Identify live hosts |
| 5️⃣ Reporting | subenum_full | Consolidate & document results |

---

## 🧰 Example One-Liners

### Run everything (deep mode, active scans enabled)
```bash
./subenum_full -d example.com -o ./reports/example -mode deep -amass-active -subfinder-active -c 30 -timeout 600
```

### Check only live hosts afterward
```bash
cat ./reports/example/all_discovered_subdomains.txt | httpx -silent -title -status-code -threads 50 -o live_hosts.txt
```

---

## 🧱 Integration Ideas

- Integrate into CI/CD pipelines for bug bounty workflows.
- Add custom API sources (SecurityTrails, VirusTotal) via environment variables.
- Combine with [Nuclei](https://github.com/projectdiscovery/nuclei) for template-based scanning.
- Export results to CSV/JSON for reporting automation.

---

## 🛡️ Best Practices

- Always get **written authorization** before scanning.
- Respect rate limits — set `-c` (threads) conservatively.
- Use **VPN or dedicated recon nodes** for isolation.
- Log all findings and timestamps for compliance.
- Keep your subenum_full binary and dependencies updated.

---

## 📜 License

MIT License © 2025 — Welford Systems / Aathil Ducky  
You are free to use and modify this tool responsibly under the terms of the MIT License.

---

## 🙌 Credits

Built with ❤️ using:
- [Go](https://go.dev/)
- [ProjectDiscovery Toolkit](https://projectdiscovery.io/)
- [OWASP Amass](https://owasp.org/)
- [Findomain](https://findomain.app/)
- [Tomnomnom Tools](https://github.com/tomnomnom)

---

## ✉️ Contact

**Maintainer:** [Aathil Ducky (Welford Systems)](mailto:contact@welfordsystems.com)  
**Project URL:** [https://github.com/aathilducky/subenum_full](https://github.com/aathilducky/subenum_full)

---

> _“Enumerate responsibly — reconnaissance is only powerful when done ethically.”_
