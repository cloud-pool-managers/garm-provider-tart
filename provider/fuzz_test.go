package provider

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/cloudbase/garm-provider-common/params"

	"github.com/cloud-pool-managers/garm-provider-tart/internal/config"
)

const fuzzCfg = `host = "h"
user = "u"
key_file = "/k"
known_hosts_file = "/kh"
base_image = "img"
`

func FuzzParseSpec(f *testing.F) {
	for _, s := range []string{``, `{}`, `null`, `{"cpu":4,"memory_mb":8192,"disk_gb":100}`, `{"cpu":-1}`, `{"x":1}`, `[`, `{"cpu":1e999}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := config.Parse([]byte(fuzzCfg), "/x")
		if err != nil {
			t.Fatal(err)
		}
		s, err := ParseSpec(b, c)
		if err != nil {
			return
		}
		if s.CPU < 1 || s.CPU > c.MaxCPU || s.MemoryMB < 1024 || s.MemoryMB > c.MaxMemoryMB || s.DiskGB < 0 || s.DiskGB > c.MaxDiskGB {
			t.Fatalf("out-of-bound spec accepted: %+v", s)
		}
	})
}

// FuzzRenderBootstrap throws hostile field values at the script renderer: it
// must either refuse or produce a script in which no field escaped its quotes.
func FuzzRenderBootstrap(f *testing.F) {
	f.Add("garm-a", "https://garm.example.org/cb", "tok", "label", "https://x/a.tgz", "a.tgz")
	f.Add("a;b", "https://x/\"; id; \"", "t\"", "l$(id)", "https://x/`id`", "../x")
	f.Fuzz(func(t *testing.T, name, cb, tok, label, dl, file string) {
		bp := bootstrap(name)
		bp.CallbackURL, bp.InstanceToken, bp.Labels = cb, tok, []string{label}
		bp.Tools = []params.RunnerApplicationDownload{{OS: sp("osx"), Architecture: sp("arm64"), DownloadURL: sp(dl), Filename: sp(file)}}
		out, err := RenderBootstrap(bp, "admin")
		if err != nil {
			return
		}
		for _, v := range []string{name, cb, tok, label, dl, file} {
			if strings.ContainsAny(v, "\"`$\\\n\r;&|<>'") && strings.Contains(string(out), v) {
				t.Fatalf("hostile value reached the script: %q", v)
			}
		}
		if _, err := json.Marshal(string(out)); err != nil {
			t.Fatal(err)
		}
	})
}
