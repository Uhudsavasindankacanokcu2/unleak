package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Uhudsavasindankacanokcu2/unleak/internal/config"
	"github.com/Uhudsavasindankacanokcu2/unleak/internal/detect"
	"github.com/Uhudsavasindankacanokcu2/unleak/internal/proxy"
	"github.com/Uhudsavasindankacanokcu2/unleak/internal/runner"
	"github.com/Uhudsavasindankacanokcu2/unleak/internal/vault"
)

var (
	version = "dev"
	commit  = "none"
)

const usageText = `unleak - local secret and PII proxy for AI coding agents

Usage:
  unleak run [flags] -- <command> [args...]   Start ephemeral proxy and wrap agent
  unleak proxy [flags]                        Run standalone local proxy
  unleak scan [flags] [path|-]                Audit files or stdin for secrets
  unleak env [flags]                          Print shell exports for proxy mode
  unleak test                                 Run in-process end-to-end self-test
  unleak version                              Print version

Examples:
  unleak run -- claude
  unleak run --pii -- codex
  unleak scan .
  unleak proxy --listen 127.0.0.1:4949
  eval "$(unleak env)"
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usageText)
		os.Exit(0)
	}

	var err error
	code := 0

	switch os.Args[1] {
	case "run":
		code, err = cmdRun(os.Args[2:])
	case "proxy":
		err = cmdProxy(os.Args[2:])
	case "scan":
		code, err = cmdScan(os.Args[2:])
	case "env":
		err = cmdEnv(os.Args[2:])
	case "test":
		err = cmdTest()
	case "version", "-v", "--version":
		fmt.Printf("unleak %s (%s)\n", version, commit)
	case "help", "-h", "--help":
		fmt.Print(usageText)
	default:
		fmt.Fprintf(os.Stderr, "unleak: unknown command %q\n\n%s", os.Args[1], usageText)
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "unleak: %v\n", err)
		os.Exit(1)
	}
	if code != 0 {
		os.Exit(code)
	}
}

type commonFlags struct {
	configPath string
	envFiles   stringList
	noDotEnv   bool
	maskPII    bool
	maskHosts  bool
	noEncoded  bool
	noEntropy  bool
	failClosed bool
	auditFile  string
}

type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func registerCommonFlags(fs *flag.FlagSet, cf *commonFlags) {
	fs.StringVar(&cf.configPath, "config", "", "path to config TOML file")
	fs.Var(&cf.envFiles, "env-file", "additional dotenv file to load (repeatable)")
	fs.BoolVar(&cf.noDotEnv, "no-dotenv", false, "disable automatic .env discovery")
	fs.BoolVar(&cf.maskPII, "pii", false, "also mask emails, Luhn credit cards, SSNs, and private IPs")
	fs.BoolVar(&cf.maskHosts, "mask-hosts", false, "also mask hostnames inside database/broker DSNs")
	fs.BoolVar(&cf.noEncoded, "no-encoded", false, "do not register base64/url-encoded .env variants")
	fs.BoolVar(&cf.noEntropy, "no-entropy", false, "disable context-aware high-entropy detection")
	fs.BoolVar(&cf.failClosed, "fail-closed", false, "return HTTP 502 instead of forwarding if masking fails")
	fs.StringVar(&cf.auditFile, "audit", "", "append metadata-only JSONL audit records to file")
}

func (cf *commonFlags) apply(baseDir string) (config.Config, error) {
	cfg, err := config.Load(cf.configPath, baseDir)
	if err != nil {
		return cfg, err
	}
	if len(cf.envFiles) > 0 {
		cfg.EnvFiles = append(cfg.EnvFiles, cf.envFiles...)
	}
	if cf.noDotEnv {
		cfg.AutoDotEnv = false
		cfg.EnvFiles = nil
	}
	if cf.maskPII {
		cfg.MaskPII = true
	}
	if cf.maskHosts {
		cfg.MaskHosts = true
	}
	if cf.noEncoded {
		cfg.MaskEncodedVariants = false
	}
	if cf.noEntropy {
		cfg.MaskEntropy = false
	}
	if cf.failClosed {
		cfg.FailClosed = true
	}
	if cf.auditFile != "" {
		cfg.AuditFile = cf.auditFile
	}
	return cfg, nil
}

func cmdRun(args []string) (int, error) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	var cf commonFlags
	var quiet bool
	registerCommonFlags(fs, &cf)
	fs.BoolVar(&quiet, "quiet", false, "suppress exit summary")

	var flagArgs, cmdArgs []string
	for i, a := range args {
		if a == "--" {
			flagArgs = args[:i]
			cmdArgs = args[i+1:]
			break
		}
	}
	if len(cmdArgs) == 0 {
		flagArgs = args
	}

	if err := fs.Parse(flagArgs); err != nil {
		return 2, err
	}
	if len(cmdArgs) == 0 {
		cmdArgs = fs.Args()
	}
	if len(cmdArgs) == 0 {
		return 2, errors.New("usage: unleak run [flags] -- <command> [args...]")
	}

	wd, _ := os.Getwd()
	cfg, err := cf.apply(wd)
	if err != nil {
		return 1, err
	}
	return runner.Run(context.Background(), runner.Options{
		Config:  cfg,
		BaseDir: wd,
		Command: cmdArgs,
		Quiet:   quiet,
	})
}

func cmdProxy(args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	var cf commonFlags
	var listen string
	var upstream string
	registerCommonFlags(fs, &cf)
	fs.StringVar(&listen, "listen", "", "listen address (default 127.0.0.1:4949)")
	fs.StringVar(&upstream, "upstream", "", "default upstream base URL for unprefixed paths")
	if err := fs.Parse(args); err != nil {
		return err
	}

	wd, _ := os.Getwd()
	cfg, err := cf.apply(wd)
	if err != nil {
		return err
	}
	if listen != "" {
		cfg.ListenAddr = listen
	}
	if upstream != "" {
		cfg.DefaultUpstream = strings.TrimRight(upstream, "/")
	}

	v, err := vault.New()
	if err != nil {
		return err
	}
	defer v.Close()

	d, envFiles, err := detect.New(v, cfg, wd)
	if err != nil {
		return err
	}
	srv, err := proxy.New(cfg, v, d, envFiles)
	if err != nil {
		return err
	}
	defer srv.Close()

	httpSrv := &http.Server{
		Addr:    cfg.ListenAddr,
		Handler: srv,
	}

	errCh := make(chan error, 1)
	go func() {
		fmt.Fprintf(os.Stderr, "unleak: listening on http://%s (%d .env files, %d literal values)\n",
			cfg.ListenAddr, envFiles, d.DotEnvCount())
		errCh <- httpSrv.ListenAndServe()
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	select {
	case sig := <-sigCh:
		fmt.Fprintf(os.Stderr, "\nunleak: received %s, shutting down\n", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

type scanReport struct {
	FilesScanned int           `json:"files_scanned"`
	TotalFound   int           `json:"total_findings"`
	Findings     []scanFinding `json:"findings"`
}

type scanFinding struct {
	File        string `json:"file"`
	Line        int    `json:"line"`
	Rule        string `json:"rule"`
	Category    string `json:"category"`
	Placeholder string `json:"placeholder"`
}

func cmdScan(args []string) (int, error) {
	fset := flag.NewFlagSet("scan", flag.ContinueOnError)
	var cf commonFlags
	var asJSON bool
	var exitCode bool
	registerCommonFlags(fset, &cf)
	fset.BoolVar(&asJSON, "json", false, "output JSON report")
	fset.BoolVar(&exitCode, "exit-code", false, "exit 1 when findings are detected")
	if err := fset.Parse(args); err != nil {
		return 2, err
	}

	target := "."
	if fset.NArg() > 0 {
		target = fset.Arg(0)
	}

	wd, _ := os.Getwd()
	baseDir := wd
	if target != "-" {
		if info, err := os.Stat(target); err == nil && info.IsDir() {
			baseDir = target
		} else if err == nil {
			baseDir = filepath.Dir(target)
		}
	}

	cfg, err := cf.apply(baseDir)
	if err != nil {
		return 1, err
	}
	v := vault.MustNew()
	defer v.Close()
	d, _, err := detect.New(v, cfg, baseDir)
	if err != nil {
		return 1, err
	}

	report := scanReport{}
	scanReader := func(name string, r io.Reader) error {
		report.FilesScanned++
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		lineNo := 0
		for sc.Scan() {
			lineNo++
			line := sc.Text()
			if bytes.IndexByte([]byte(line), 0) >= 0 {
				return nil // skip binary content
			}
			_, found := d.MaskString(line)
			for _, f := range found {
				report.Findings = append(report.Findings, scanFinding{
					File:        name,
					Line:        lineNo,
					Rule:        f.Rule,
					Category:    f.Category,
					Placeholder: f.Placeholder,
				})
			}
		}
		return sc.Err()
	}

	if target == "-" {
		if err := scanReader("<stdin>", os.Stdin); err != nil {
			return 1, err
		}
	} else {
		info, err := os.Stat(target)
		if err != nil {
			return 1, err
		}
		if !info.IsDir() {
			f, err := os.Open(target)
			if err != nil {
				return 1, err
			}
			err = scanReader(target, f)
			_ = f.Close()
			if err != nil {
				return 1, err
			}
		} else {
			err := filepath.WalkDir(target, func(path string, de fs.DirEntry, werr error) error {
				if werr != nil {
					return nil
				}
				name := de.Name()
				if de.IsDir() {
					switch name {
					case ".git", "node_modules", "vendor", "dist", "build", ".next", "target", "__pycache__":
						return filepath.SkipDir
					}
					return nil
				}
				if fi, err := de.Info(); err != nil || !fi.Mode().IsRegular() || fi.Size() > 2<<20 {
					return nil
				}
				f, err := os.Open(path)
				if err != nil {
					return nil
				}
				rel, _ := filepath.Rel(target, path)
				if rel == "" {
					rel = path
				}
				serr := scanReader(rel, f)
				_ = f.Close()
				return serr
			})
			if err != nil {
				return 1, err
			}
		}
	}

	report.TotalFound = len(report.Findings)
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		for _, f := range report.Findings {
			fmt.Printf("%s:%d  %-24s  %s\n", f.File, f.Line, f.Rule, f.Placeholder)
		}
		fmt.Printf("\nscanned %d files, %d findings (values redacted)\n", report.FilesScanned, report.TotalFound)
	}

	if exitCode && report.TotalFound > 0 {
		return 1, nil
	}
	return 0, nil
}

func cmdEnv(args []string) error {
	fs := flag.NewFlagSet("env", flag.ContinueOnError)
	var listen string
	var shell string
	fs.StringVar(&listen, "listen", config.DefaultListenAddr, "running proxy address")
	fs.StringVar(&shell, "shell", "sh", "shell syntax: sh or fish")
	if err := fs.Parse(args); err != nil {
		return err
	}

	baseURL := "http://" + strings.TrimPrefix(strings.TrimPrefix(listen, "http://"), "https://")
	envs := runner.ProviderEnv(baseURL)
	for _, kv := range envs {
		k, v, _ := strings.Cut(kv, "=")
		if shell == "fish" {
			fmt.Printf("set -gx %s %q\n", k, v)
		} else {
			fmt.Printf("export %s=%q\n", k, v)
		}
	}
	return nil
}

func cmdTest() error {
	start := time.Now()
	dir, err := os.MkdirTemp("", "unleak-selftest-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	envSecret := "selftest-opaque-vendor-token-2026"
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("VENDOR_TOKEN="+envSecret+"\n"), 0o600); err != nil {
		return err
	}

	cases := []struct {
		name  string
		value string
	}{
		{"stripe", "sk_" + "live_51SelfTestStripeSecret999999"},
		{"aws", "AKIA" + "IOSFODNN7EXAMPLE"},
		{"github", "ghp_" + "0123456789abcdefghijklmnopqrstuvwxyz"},
		{"jwt", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"},
		{"dsn", "appuser:s3cr3tPass123"},
		{"pem", "-----BEGIN RSA PRIVATE " + "KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds\n-----END RSA PRIVATE KEY-----"},
		{"dotenv", envSecret},
	}

	var leakedUpstream int
	var seenOnce map[string]string
	seenOnce = make(map[string]string)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		for _, tc := range cases {
			if bytes.Contains(body, []byte(tc.value)) {
				leakedUpstream++
			}
		}
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		text := req["messages"].([]any)[0].(map[string]any)["content"].(string)
		turn := req["turn"].(string)
		if turn == "1" {
			seenOnce["prompt"] = text
		} else if turn == "2" && seenOnce["prompt"] != text {
			leakedUpstream += 100
		}

		// Stream the masked prompt back byte-by-byte inside Anthropic SSE text deltas.
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		for i := 0; i < len(text); i += 3 {
			end := i + 3
			if end > len(text) {
				end = len(text)
			}
			ev, _ := json.Marshal(map[string]any{
				"type":  "content_block_delta",
				"index": 0,
				"delta": map[string]any{
					"type": "text_delta",
					"text": text[i:end],
				},
			})
			_, _ = io.WriteString(w, "event: content_block_delta\ndata: "+string(ev)+"\n\n")
			flusher.Flush()
		}
		_, _ = io.WriteString(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
		flusher.Flush()
	}))
	defer upstream.Close()

	v, err := vault.New()
	if err != nil {
		return err
	}
	defer v.Close()

	cfg := config.Default()
	cfg.Upstreams["anthropic"] = upstream.URL
	d, envFiles, err := detect.New(v, cfg, dir)
	if err != nil {
		return err
	}
	srv, err := proxy.New(cfg, v, d, envFiles)
	if err != nil {
		return err
	}
	defer srv.Close()

	px := httptest.NewServer(srv)
	defer px.Close()

	prompt := fmt.Sprintf("stripe=%s aws=%s gh=%s jwt=%s url=postgres://%s@db.internal:5432/app\n%s\nenv=%s",
		cases[0].value, cases[1].value, cases[2].value, cases[3].value, cases[4].value, cases[5].value, cases[6].value)

	for _, turn := range []string{"1", "2"} {
		payload, _ := json.Marshal(map[string]any{
			"turn":     turn,
			"messages": []any{map[string]any{"role": "user", "content": prompt}},
		})
		resp, err := http.Post(px.URL+"/anthropic/v1/messages", "application/json", bytes.NewReader(payload))
		if err != nil {
			return err
		}
		var rebuilt strings.Builder
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			line := sc.Text()
			if !strings.HasPrefix(line, "data: ") {
				continue
			}
			var obj map[string]any
			if err := json.Unmarshal([]byte(line[6:]), &obj); err != nil {
				continue
			}
			if obj["type"] == "content_block_delta" {
				rebuilt.WriteString(obj["delta"].(map[string]any)["text"].(string))
			}
		}
		_ = resp.Body.Close()

		if rebuilt.String() != prompt {
			return fmt.Errorf("turn %s round-trip mismatch (got %d bytes, want %d bytes)", turn, rebuilt.Len(), len(prompt))
		}
	}

	if leakedUpstream != 0 {
		return fmt.Errorf("self-test failed: leakedUpstream/cacheMismatch=%d", leakedUpstream)
	}

	st := srv.Stats(0)
	fmt.Printf("ok  %d secret classes verified across 3-byte SSE splits (2 cache-identical turns)\n", len(cases))
	fmt.Printf("ok  upstream leaks: 0\n")
	fmt.Printf("ok  client restoration: exact (%d masked, %d restored)\n", st.MaskedTotal, st.RestoredTotal)
	fmt.Printf("ok  elapsed: %s\n", time.Since(start).Round(time.Microsecond))
	return nil
}
