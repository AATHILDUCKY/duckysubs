// subenum_full.go
// A responsible subdomain enumeration orchestration tool (passive + active) with reporting.
// Use only against targets you own or have permission to test.

package main

import (
	"bufio"
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	domain             string
	outputDir          string
	timeoutSec         int
	concurrency        int
	httpxTimeout       int
	mode               string // "fast" or "deep"
	useAmassActive     bool
	useSubfinderActive bool
)

func runCmd(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var out bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		return out.String(), fmt.Errorf("%s %v: %v: %s", name, args, err, stderr.String())
	}
	return out.String(), nil
}

func writeLines(path string, lines []string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	for _, l := range lines {
		_, _ = w.WriteString(l + "\n")
	}
	return w.Flush()
}

func dedupeNormalize(lines []string) []string {
	set := map[string]struct{}{}
	out := []string{}
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		l = strings.ToLower(l)
		l = strings.TrimPrefix(l, "*.")
		l = strings.TrimPrefix(l, "http://")
		l = strings.TrimPrefix(l, "https://")
		l = strings.TrimRight(l, "/")
		if l == "" {
			continue
		}
		if _, ok := set[l]; !ok {
			set[l] = struct{}{}
			out = append(out, l)
		}
	}
	sort.Strings(out)
	return out
}

func runSubfinder(ctx context.Context, domain string, active bool) ([]string, error) {
	args := []string{"-d", domain, "-silent"}
	if active {
		// subfinder -active (noisy) - use only with permission
		args = append(args, "-active")
	}
	out, err := runCmd(ctx, "subfinder", args...)
	if err != nil {
		return nil, err
	}
	return strings.Split(out, "\n"), nil
}

func runFindomain(ctx context.Context, domain string) ([]string, error) {
	out, err := runCmd(ctx, "findomain", "-t", domain, "-q")
	if err != nil {
		return nil, err
	}
	return strings.Split(out, "\n"), nil
}

func runAssetfinder(ctx context.Context, domain string) ([]string, error) {
	out, err := runCmd(ctx, "assetfinder", "--subs-only", domain)
	if err != nil {
		return nil, err
	}
	return strings.Split(out, "\n"), nil
}

func runAmass(ctx context.Context, domain string, active bool) ([]string, error) {
	args := []string{"enum", "-d", domain, "-silent", "-nolocaldb", "-noalts"}
	if !active {
		args = []string{"enum", "-passive", "-d", domain, "-silent", "-nolocaldb", "-noalts"}
	}
	if active {
		// explicit active enumerations (noisy)
		args = []string{"enum", "-active", "-d", domain, "-silent", "-nolocaldb", "-noalts"}
	}
	out, err := runCmd(ctx, "amass", args...)
	if err != nil {
		return nil, err
	}
	return strings.Split(out, "\n"), nil
}

func crtShLookup(ctx context.Context, domain string) ([]string, error) {
	escaped := "%" + domain
	url := fmt.Sprintf("https://crt.sh/?q=%s&output=json", escaped)
	out, err := runCmd(ctx, "curl", "-s", url)
	if err != nil {
		return nil, err
	}
	lines := []string{}
	// crude, but works: look for "name_value" and "common_name"
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if strings.Contains(line, "\"name_value\"") || strings.Contains(line, "\"common_name\"") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				val := strings.TrimSpace(parts[1])
				val = strings.Trim(val, `", `)
				// may contain \n separated values
				parts := strings.Split(val, `\n`)
				for _, p := range parts {
					p = strings.TrimSpace(p)
					if p != "" {
						lines = append(lines, p)
					}
				}
			}
		}
	}
	return lines, nil
}

func probeLiveness(ctx context.Context, inputs []string, outPath string) ([]string, error) {
	args := []string{"-silent", "-title", "-status-code", "-o", outPath, "-threads", fmt.Sprintf("%d", concurrency), "-timeout", fmt.Sprintf("%d", httpxTimeout)}
	cmd := exec.CommandContext(ctx, "httpx", args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	wg := sync.WaitGroup{}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for _, h := range inputs {
			_, _ = stdin.Write([]byte(h + "\n"))
		}
		_ = stdin.Close()
	}()
	err = cmd.Run()
	wg.Wait()
	if err != nil {
		return nil, fmt.Errorf("httpx error: %v: %s", err, stderr.String())
	}
	// read file
	f, err := os.Open(outPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	live := []string{}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) > 0 {
			h := strings.TrimPrefix(parts[0], "http://")
			h = strings.TrimPrefix(h, "https://")
			h = strings.TrimRight(h, "/")
			live = append(live, h)
		}
	}
	return dedupeNormalize(live), nil
}

func main() {
	flag.StringVar(&domain, "d", "", "domain to enumerate (required)")
	flag.StringVar(&outputDir, "o", "./output", "output directory")
	flag.IntVar(&timeoutSec, "timeout", 180, "timeout seconds per tool")
	flag.IntVar(&concurrency, "c", runtime.NumCPU(), "concurrency for httpx")
	flag.IntVar(&httpxTimeout, "httpx-timeout", 10, "httpx request timeout seconds")
	flag.StringVar(&mode, "mode", "fast", "mode: fast (passive) or deep (includes active)")
	flag.BoolVar(&useAmassActive, "amass-active", false, "enable amass active (noisy) mode")
	flag.BoolVar(&useSubfinderActive, "subfinder-active", false, "enable subfinder active (noisy) mode")
	flag.Parse()

	if domain == "" {
		fmt.Println("domain required: -d example.com")
		os.Exit(1)
	}
	if mode != "fast" && mode != "deep" {
		fmt.Println("mode must be 'fast' or 'deep'")
		os.Exit(1)
	}

	_ = os.MkdirAll(outputDir, 0o755)
	ctx := context.Background()
	toolTimeout := time.Duration(timeoutSec) * time.Second
	var mu sync.Mutex
	passiveResults := []string{}
	activeResults := []string{}
	errorsList := []string{}

	add := func(list *[]string, res []string) {
		mu.Lock()
		defer mu.Unlock()
		for _, r := range res {
			if strings.TrimSpace(r) != "" {
				*list = append(*list, r)
			}
		}
	}

	// Define tools and whether they are passive by default
	type toolRun struct {
		name   string
		active bool // does this run actively (noisy)
		fn     func(context.Context, string) ([]string, error)
	}
	// wrapper to adapt functions with different signatures
	subfinderPassive := func(ctx context.Context, d string) ([]string, error) {
		return runSubfinder(ctx, d, false)
	}
	subfinderActiveFn := func(ctx context.Context, d string) ([]string, error) {
		return runSubfinder(ctx, d, true)
	}
	amassPassiveFn := func(ctx context.Context, d string) ([]string, error) {
		return runAmass(ctx, d, false)
	}
	amassActiveFn := func(ctx context.Context, d string) ([]string, error) {
		return runAmass(ctx, d, true)
	}
	findomainFn := func(ctx context.Context, d string) ([]string, error) { return runFindomain(ctx, d) }
	assetfinderFn := func(ctx context.Context, d string) ([]string, error) { return runAssetfinder(ctx, d) }
	crtshFn := func(ctx context.Context, d string) ([]string, error) { return crtShLookup(ctx, d) }

	// Build run list depending on mode
	runList := []toolRun{}

	// Passive-only tools (fast)
	runList = append(runList, toolRun{"crt.sh (passive)", false, crtshFn})
	runList = append(runList, toolRun{"findomain (fast/passive)", false, findomainFn})
	runList = append(runList, toolRun{"assetfinder (passive)", false, assetfinderFn})
	runList = append(runList, toolRun{"subfinder (passive)", false, subfinderPassive})
	runList = append(runList, toolRun{"amass (passive)", false, amassPassiveFn})

	// If mode deep, add active tools (optionally controlled by flags)
	if mode == "deep" {
		// subfinder active if requested
		if useSubfinderActive {
			runList = append(runList, toolRun{"subfinder (active)", true, subfinderActiveFn})
		}
		// amass active if requested
		if useAmassActive {
			runList = append(runList, toolRun{"amass (active)", true, amassActiveFn})
		}
		// You can optionally add other active/noisy tools here if desired and permitted
	}

	// Execute tools concurrently (with per-tool timeout)
	var wg sync.WaitGroup
	for _, t := range runList {
		wg.Add(1)
		go func(tr toolRun) {
			defer wg.Done()
			fmt.Printf("[*] running %s ... (active=%v)\n", tr.name, tr.active)
			cctx, cancel := context.WithTimeout(ctx, toolTimeout)
			defer cancel()
			res, err := tr.fn(cctx, domain)
			if err != nil {
				mu.Lock()
				errorsList = append(errorsList, fmt.Sprintf("%s: %v", tr.name, err))
				mu.Unlock()
				return
			}
			if tr.active {
				add(&activeResults, res)
			} else {
				add(&passiveResults, res)
			}
			// also save raw file for the tool
			clean := dedupeNormalize(res)
			if len(clean) > 0 {
				fname := fmt.Sprintf("%s_%s.txt", strings.ReplaceAll(domain, ".", "_"), strings.ReplaceAll(strings.ToLower(strings.Fields(tr.name)[0]), "(", "_"))
				_ = writeLines(filepath.Join(outputDir, fname), clean)
			}
		}(t)
	}
	wg.Wait()

	if len(errorsList) > 0 {
		fmt.Println("[!] some tool errors:")
		for _, e := range errorsList {
			fmt.Println("    ", e)
		}
	}

	// Merge and dedupe passive & active
	passiveUnique := dedupeNormalize(passiveResults)
	activeUnique := dedupeNormalize(activeResults)

	// Save separate lists
	passivePath := filepath.Join(outputDir, "passive_subdomains.txt")
	activePath := filepath.Join(outputDir, "active_subdomains.txt")
	allDiscoveredPath := filepath.Join(outputDir, "all_discovered_subdomains.txt")
	_ = writeLines(passivePath, passiveUnique)
	_ = writeLines(activePath, activeUnique)

	// merge both for full list
	mergedMap := map[string]struct{}{}
	for _, p := range passiveUnique {
		mergedMap[p] = struct{}{}
	}
	for _, a := range activeUnique {
		mergedMap[a] = struct{}{}
	}
	mergedList := []string{}
	for k := range mergedMap {
		mergedList = append(mergedList, k)
	}
	sort.Strings(mergedList)
	_ = writeLines(allDiscoveredPath, mergedList)
	fmt.Printf("[+] discovered total %d unique subdomains (passive: %d, active: %d)\n", len(mergedList), len(passiveUnique), len(activeUnique))

	// Probe liveness using httpx
	fmt.Println("[*] probing liveness (httpx) ...")
	httpxOutTmp := filepath.Join(outputDir, "httpx_probe_raw.txt")
	liveList, err := probeLiveness(ctx, mergedList, httpxOutTmp)
	if err != nil {
		fmt.Println("[!] httpx probe failed:", err)
		// fallback: empty live list
		liveList = []string{}
	}
	allActivePath := filepath.Join(outputDir, "allactivesubdomains.txt")
	_ = writeLines(allActivePath, liveList)
	fmt.Printf("[+] %d live/responsive hosts saved to %s\n", len(liveList), allActivePath)

	// Build report.md
	reportPath := filepath.Join(outputDir, "report.md")
	if err := buildReport(reportPath, domain, mode, passiveUnique, activeUnique, mergedList, liveList, toolTimeout); err != nil {
		fmt.Println("[!] failed to build report:", err)
	} else {
		fmt.Printf("[+] report generated: %s\n", reportPath)
	}

	fmt.Println("[*] finished.")
}

func buildReport(reportPath, domain, mode string, passive, active, merged, live []string, timeout time.Duration) error {
	f, err := os.Create(reportPath)
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriter(f)

	fmt.Fprintln(w, "# Subdomain Enumeration Report")
	fmt.Fprintln(w)
	fmt.Fprintf(w, "- **Target:** %s\n", domain)
	fmt.Fprintf(w, "- **Mode:** %s\n", mode)
	fmt.Fprintf(w, "- **Generated:** %s\n", time.Now().UTC().Format(time.RFC3339))
	fmt.Fprintln(w)
	fmt.Fprintln(w, "## Summary")
	fmt.Fprintln(w)
	fmt.Fprintf(w, "- Passive-discovered subdomains: %d\n", len(passive))
	fmt.Fprintf(w, "- Active-discovered subdomains: %d\n", len(active))
	fmt.Fprintf(w, "- Total unique discovered: %d\n", len(merged))
	fmt.Fprintf(w, "- Live/HTTP responsive hosts: %d\n", len(live))
	fmt.Fprintln(w)
	fmt.Fprintln(w, "## Files Generated")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "- `passive_subdomains.txt` — passive sources output")
	fmt.Fprintln(w, "- `active_subdomains.txt` — active sources output (if any)")
	fmt.Fprintln(w, "- `all_discovered_subdomains.txt` — merged unique list")
	fmt.Fprintln(w, "- `allactivesubdomains.txt` — hosts responsive over HTTP (httpx)")
	fmt.Fprintln(w, "- `report.md` — this file")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "## Passive Sources (what we ran)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Passive tools/collections used:")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "- crt.sh (certificate transparency)")
	fmt.Fprintln(w, "- findomain")
	fmt.Fprintln(w, "- assetfinder")
	fmt.Fprintln(w, "- subfinder (passive mode)")
	fmt.Fprintln(w, "- amass (passive mode)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "## Active/Noisy Sources (what we ran)")
	fmt.Fprintln(w)
	if len(active) == 0 {
		fmt.Fprintln(w, "- None executed (mode fast or active tools not requested).")
	} else {
		fmt.Fprintln(w, "- amass (active) (if enabled)")
		fmt.Fprintln(w, "- subfinder (active) (if enabled)")
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "## Discovered Subdomains (sample / overview)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| Category | Count | Example entries |")
	fmt.Fprintln(w, "|---|---:|---|")
	fmt.Fprintf(w, "| Passive | %d | %s |\n", len(passive), sampleEntries(passive, 3))
	fmt.Fprintf(w, "| Active | %d | %s |\n", len(active), sampleEntries(active, 3))
	fmt.Fprintf(w, "| Merged | %d | %s |\n", len(merged), sampleEntries(merged, 5))
	fmt.Fprintln(w)
	fmt.Fprintln(w, "## Live/Responsive Hosts (HTTP)")
	fmt.Fprintln(w)
	if len(live) == 0 {
		fmt.Fprintln(w, "No HTTP-responsive hosts found with httpx (or probe failed).")
	} else {
		fmt.Fprintln(w, "| Host | Notes |")
		fmt.Fprintln(w, "|---|---|")
		for _, h := range live {
			fmt.Fprintf(w, "| %s | responsive over HTTP (see allactivesubdomains.txt) |\n", h)
		}
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "## Recommended Next Steps (penetration test plan starter)")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "1. Review `allactivesubdomains.txt` to prioritize live targets for HTTP-based testing (authentication, directory fuzzing, common parameters).")
	fmt.Fprintln(w, "2. For hosts behind authentication, obtain credentials or test accounts as per scope.")
	fmt.Fprintln(w, "3. Run targeted scans (nmap/naabu) against prioritized IPs (with permission).")
	fmt.Fprintln(w, "4. Document scope, time windows, and point-of-contact before performing any noisy or intrusive tests.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "## Reproducible Commands (copy & run locally)")
	fmt.Fprintln(w)
	fmt.Fprintf(w, "### Passive (fast):\n\n```\n# crt.sh (via curl)\ncurl -s \"https://crt.sh/?q=%%%s&output=json\" | jq -r '.[].name_value' | sed 's/\\\\n/\\n/g'\n\n# findomain\nfindomain -t %s -q\n\n# assetfinder\nassetfinder --subs-only %s\n\n# subfinder (passive)\nsubfinder -d %s -silent\n\n# amass passive\namass enum -passive -d %s -silent -nolocaldb -noalts\n```\n\n", domain, domain, domain, domain, domain)
	fmt.Fprintln(w)
	if mode == "deep" {
		fmt.Fprintf(w, "### Active / Deep (only with explicit permission):\n\n```\n# amass active (noisy):\namass enum -active -d %s -nolocaldb -noalts -silent\n\n# subfinder active (if installed & allowed):\nsubfinder -d %s -active -silent\n\n# httpx probe to check live hosts\ncat all_discovered_subdomains.txt | httpx -silent -title -status-code -threads %d -timeout %d -o allactivesubdomains.txt\n```\n\n", domain, domain, concurrency, httpxTimeout)
	} else {
		fmt.Fprintln(w, "Active/noisy commands omitted because mode != deep.")
		fmt.Fprintln(w)
	}
	fmt.Fprintln(w, "## Notes & Warnings")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "- This tool aggregates multiple sources. Passive sources are lower-noise; active sources are noisy. Use active only with permission.")
	fmt.Fprintln(w, "- HTTP probe uses `httpx`; tune `-threads` and `-timeout` to avoid overloading target or your network.")
	fmt.Fprintln(w, "- Keep records of authorization and test windows for audit purposes.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "----")
	fmt.Fprintln(w, "Generated by subenum_full (Go).")
	return w.Flush()
}

func sampleEntries(list []string, n int) string {
	if len(list) == 0 {
		return "-"
	}
	limit := n
	if len(list) < n {
		limit = len(list)
	}
	return strings.Join(list[:limit], ", ")
}
