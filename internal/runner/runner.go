package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Uhudsavasindankacanokcu2/unleak/internal/config"
	"github.com/Uhudsavasindankacanokcu2/unleak/internal/detect"
	"github.com/Uhudsavasindankacanokcu2/unleak/internal/proxy"
	"github.com/Uhudsavasindankacanokcu2/unleak/internal/vault"
	"github.com/Uhudsavasindankacanokcu2/unleak/internal/watch"
)

// Options controls wrapped child-process execution.
type Options struct {
	Config  config.Config
	BaseDir string
	Command []string
	Quiet   bool
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
}

// ProviderEnv returns the environment variables that route supported coding
// agents and SDKs through a running unleak proxy at baseURL (http://host:port).
func ProviderEnv(baseURL string) []string {
	baseURL = strings.TrimRight(baseURL, "/")
	return []string{
		"ANTHROPIC_BASE_URL=" + baseURL + "/anthropic",
		"OPENAI_BASE_URL=" + baseURL + "/openai/v1",
		"OPENAI_API_BASE=" + baseURL + "/openai/v1",
		"GOOGLE_GEMINI_BASE_URL=" + baseURL + "/gemini",
		"GEMINI_API_BASE_URL=" + baseURL + "/gemini",
		"OPENROUTER_BASE_URL=" + baseURL + "/openrouter/v1",
		"DEEPSEEK_BASE_URL=" + baseURL + "/deepseek/v1",
		"UNLEAK_ACTIVE=1",
		"UNLEAK_STATS_URL=" + baseURL + "/_unleak/stats",
	}
}

// ApplyUpstreamEnvChains inherits pre-existing provider base URLs from env
// so unleak chains cleanly upstream of routers like LiteLLM, caveman, or magpie.
func ApplyUpstreamEnvChains(cfg *config.Config, environ []string) {
	envMap := make(map[string]string, len(environ))
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok {
			envMap[k] = v
		}
	}
	if cfg.Upstreams == nil {
		cfg.Upstreams = make(map[string]string)
	}
	if envMap["UNLEAK_ACTIVE"] == "1" {
		// Prevent self-chaining if nested inside an existing unleak session.
		return
	}
	chain := []struct {
		provider string
		keys     []string
		trimSuf  string
	}{
		{"anthropic", []string{"ANTHROPIC_BASE_URL"}, ""},
		{"openai", []string{"OPENAI_BASE_URL", "OPENAI_API_BASE"}, "/v1"},
		{"gemini", []string{"GOOGLE_GEMINI_BASE_URL", "GEMINI_API_BASE_URL"}, ""},
		{"openrouter", []string{"OPENROUTER_BASE_URL"}, "/v1"},
		{"deepseek", []string{"DEEPSEEK_BASE_URL"}, "/v1"},
	}
	for _, item := range chain {
		for _, k := range item.keys {
			val := strings.TrimRight(strings.TrimSpace(envMap[k]), "/")
			if val == "" || strings.Contains(val, "127.0.0.1") && strings.Contains(val, "/"+item.provider) {
				continue
			}
			if item.trimSuf != "" {
				val = strings.TrimSuffix(val, item.trimSuf)
			}
			cfg.Upstreams[item.provider] = val
			break
		}
	}
}

// Run starts an ephemeral local proxy, executes opts.Command with provider base
// URLs redirected to it, zeroes the vault on exit, and returns the child exit code.
func Run(ctx context.Context, opts Options) (int, error) {
	if len(opts.Command) == 0 {
		return 1, errors.New("no command specified")
	}
	if opts.Stdin == nil {
		opts.Stdin = os.Stdin
	}
	if opts.Stdout == nil {
		opts.Stdout = os.Stdout
	}
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}
	if opts.BaseDir == "" {
		if wd, err := os.Getwd(); err == nil {
			opts.BaseDir = wd
		}
	}

	cfg := opts.Config
	environ := os.Environ()
	ApplyUpstreamEnvChains(&cfg, environ)

	v, err := vault.New()
	if err != nil {
		return 1, err
	}
	defer v.Close()

	d, dotEnvFiles, err := detect.New(v, cfg, opts.BaseDir)
	if err != nil {
		return 1, err
	}
	srv, err := proxy.New(cfg, v, d, dotEnvFiles)
	if err != nil {
		return 1, err
	}
	defer srv.Close()

	watchCtx, stopWatch := context.WithCancel(ctx)
	defer stopWatch()
	if cfg.WatchEnv && (cfg.AutoDotEnv || len(cfg.EnvFiles) > 0) {
		go watch.Watch(watchCtx, time.Second, opts.BaseDir, "", cfg.EnvFiles, func() {
			if nd, nf, rerr := detect.New(v, cfg, opts.BaseDir); rerr == nil {
				srv.SwapDetector(nd, nf)
			}
		})
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 1, fmt.Errorf("listen ephemeral port: %w", err)
	}
	httpSrv := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = httpSrv.Serve(ln)
	}()
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	proxyURL := "http://" + ln.Addr().String()
	cmd := exec.CommandContext(ctx, opts.Command[0], opts.Command[1:]...)
	cmd.Stdin = opts.Stdin
	cmd.Stdout = opts.Stdout
	cmd.Stderr = opts.Stderr
	cmd.Env = mergeEnv(environ, ProviderEnv(proxyURL))

	if err := cmd.Start(); err != nil {
		return 1, fmt.Errorf("start %s: %w", opts.Command[0], err)
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	doneCh := make(chan struct{})
	go func() {
		for {
			select {
			case sig := <-sigCh:
				if cmd.Process != nil {
					_ = cmd.Process.Signal(sig)
				}
			case <-doneCh:
				return
			}
		}
	}()

	waitErr := cmd.Wait()
	signal.Stop(sigCh)
	close(doneCh)

	exitCode := 0
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			return 1, waitErr
		}
	}

	if !opts.Quiet {
		st := srv.Stats(0)
		if st.MaskedTotal > 0 || st.RestoredTotal > 0 || st.ExfilBlocked > 0 || st.DotEnvFiles > 0 {
			fmt.Fprintf(opts.Stderr, "unleak: masked %d, restored %d, exfil-blocked %d (%d unique, %d .env)\n",
				st.MaskedTotal, st.RestoredTotal, st.ExfilBlocked, st.VaultEntries, st.DotEnvFiles)
		}
	}

	return exitCode, nil
}

func mergeEnv(base, overrides []string) []string {
	overrideKeys := make(map[string]bool, len(overrides))
	for _, kv := range overrides {
		if k, _, ok := strings.Cut(kv, "="); ok {
			overrideKeys[k] = true
		}
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if ok && overrideKeys[k] {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, overrides...)
	return out
}
