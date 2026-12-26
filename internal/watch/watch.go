package watch

import (
	"context"
	"os"
	"path/filepath"
	"time"
)

var defaultWatchDotEnvNames = []string{
	".env",
	".env.local",
	".env.development",
	".env.development.local",
	".env.production",
	".env.production.local",
	".env.staging",
	".env.test",
}

type fileSig struct {
	modTime int64
	size    int64
}

// Watch polls target dotenv and config files every interval and invokes onChange
// whenever any watched file is created, edited, or deleted.
func Watch(ctx context.Context, interval time.Duration, baseDir, cfgPath string, explicitEnvFiles []string, onChange func()) {
	if interval <= 0 {
		interval = time.Second
	}
	if baseDir == "" {
		baseDir = "."
	}

	paths := buildPaths(baseDir, cfgPath, explicitEnvFiles)
	last := snapshot(paths)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cur := snapshot(paths)
			if changed(last, cur) {
				last = cur
				if onChange != nil {
					onChange()
				}
			}
		}
	}
}

func buildPaths(baseDir, cfgPath string, explicitEnvFiles []string) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(p string) {
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}

	if cfgPath != "" {
		add(cfgPath)
	} else {
		add(filepath.Join(baseDir, ".unleak.toml"))
	}
	if len(explicitEnvFiles) > 0 {
		for _, p := range explicitEnvFiles {
			if !filepath.IsAbs(p) {
				p = filepath.Join(baseDir, p)
			}
			add(p)
		}
	} else {
		for _, name := range defaultWatchDotEnvNames {
			add(filepath.Join(baseDir, name))
		}
	}
	return out
}

func snapshot(paths []string) map[string]fileSig {
	m := make(map[string]fileSig, len(paths))
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		m[p] = fileSig{
			modTime: fi.ModTime().UnixNano(),
			size:    fi.Size(),
		}
	}
	return m
}

func changed(a, b map[string]fileSig) bool {
	if len(a) != len(b) {
		return true
	}
	for k, va := range a {
		if vb, ok := b[k]; !ok || va != vb {
			return true
		}
	}
	return false
}
