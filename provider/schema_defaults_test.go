package provider

import (
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cloud-pool-managers/garm-provider-tart/internal/config"
)

const minimalTOML = `
host = "127.0.0.1"
user = "tartrunner"
key_file = "/etc/garm/tart/id"
known_hosts_file = "/etc/garm/tart/kh"
base_image = "ghcr.io/x/y:1"
`

// codeDefaults reads the defaults the code applies, keyed by TOML name and
// rendered the way a schema or the README writes them.
func codeDefaults(t *testing.T) map[string]string {
	t.Helper()
	c, err := config.Parse([]byte(minimalTOML), "/etc/garm")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	v := reflect.ValueOf(*c)
	for i := 0; i < v.NumField(); i++ {
		tag := v.Type().Field(i).Tag.Get("toml")
		if tag == "" || tag == "-" {
			continue
		}
		switch f := v.Field(i).Interface().(type) {
		case string:
			out[tag] = f
		case int:
			out[tag] = strconv.Itoa(f)
		case config.Duration:
			out[tag] = f.Duration.String()
		}
	}
	return out
}

// normalise renders "10m0s" and "10m" alike.
func normalise(s string) string {
	if d, err := time.ParseDuration(s); err == nil {
		return d.String()
	}
	return s
}

// The JSON schema, the code and the README each state the defaults; the three
// must agree (the schema once said clone 30m, bootstrap 15m, lock 10m).
func TestSchemaCodeAndREADMEDefaultsAgree(t *testing.T) {
	var schema struct {
		Properties map[string]struct {
			Default any `json:"default"`
		} `json:"properties"`
	}
	if err := json.Unmarshal([]byte(configSchema), &schema); err != nil {
		t.Fatal(err)
	}
	code := codeDefaults(t)
	n := 0
	for key, p := range schema.Properties {
		if p.Default == nil {
			continue
		}
		n++
		var got string
		switch d := p.Default.(type) {
		case string:
			got = d
		case float64:
			got = strconv.Itoa(int(d))
		}
		want, ok := code[key]
		if !ok {
			t.Errorf("schema default for %s has no field in the code", key)
			continue
		}
		if normalise(got) != normalise(want) {
			t.Errorf("%s: schema default %q, code default %q", key, got, want)
		}
	}
	if n < 15 {
		t.Fatalf("only %d schema defaults read", n)
	}
	// Every defaulted numeric limit is in the schema too.
	for _, key := range []string{"max_cpu", "max_memory_mb", "max_disk_gb"} {
		if schema.Properties[key].Default == nil {
			t.Errorf("schema has no default for %s", key)
		}
	}

	readme, err := os.ReadFile("../README.md")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?m)^# (\w+)\s*=\s*"?([^"\s#]*)"?`)
	seen := 0
	for _, m := range re.FindAllStringSubmatch(string(readme), -1) {
		want, ok := code[m[1]]
		if !ok || want == "" || m[1] == "lock_file" || m[1] == "log_dir" || strings.TrimSpace(m[2]) == "" {
			continue
		}
		seen++
		if normalise(m[2]) != normalise(want) {
			t.Errorf("README: %s = %s, code default %s", m[1], m[2], want)
		}
	}
	if seen < 14 {
		t.Fatalf("only %d README defaults read", seen)
	}
}
