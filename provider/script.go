package provider

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"

	"github.com/cloudbase/garm-provider-common/cloudconfig"
	"github.com/cloudbase/garm-provider-common/params"

	"github.com/cloud-pool-managers/garm-provider-tart/internal/safe"
)

// darwinTemplate is the macOS counterpart of cloudconfig.CloudConfigTemplate
// (upstream ships Linux and Windows only). It is rendered by
// cloudconfig.InstallRunnerScript with upstream's InstallRunnerParams, after
// every value has passed internal/safe, so the double-quoted shell strings
// below cannot be broken out of. The script is delivered on stdin; the whole
// body is a function called with </dev/null so no command can swallow the
// rest of the script from stdin.
const darwinTemplate = `#!/bin/bash
set -euo pipefail
umask 077

main() {
CALLBACK_URL="{{ .CallbackURL }}"
METADATA_URL="{{ .MetadataURL }}"
BEARER_TOKEN="{{ .CallbackToken }}"
RUN_HOME="$HOME/actions-runner"

# The bearer token reaches curl through a process-substitution header file,
# never on a command line.
gcurl() { curl --retry 5 --retry-delay 5 --retry-connrefused --fail -s -H @<(printf 'Authorization: Bearer %s' "$BEARER_TOKEN") "$@"; }

STATUS_URL="${CALLBACK_URL%/}"
STATUS_URL="${STATUS_URL%/status}"
call() { gcurl -X POST -H 'Accept: application/json' -d "$1" "${STATUS_URL}/status" || echo "failed to call home" >&2; }
sendStatus() { call "{\"status\": \"installing\", \"message\": \"$1\"}"; }
fail() { call "{\"status\": \"failed\", \"message\": \"$1\"}"; exit 1; }
success() { call "{\"status\": \"idle\", \"message\": \"$1\", \"agent_id\": ${2:-null}}"; }
systemInfo() {
	gcurl -X POST -H 'Accept: application/json' \
		-d "{\"os_name\": \"$(sw_vers -productName)\", \"os_version\": \"$(sw_vers -productVersion)\", \"agent_id\": ${1:-null}}" \
		"${STATUS_URL}/system-info/" || true
}

[ "$(id -un)" = "{{ .RunnerUsername }}" ] || fail "guest agent runs as another user than guest_user {{ .RunnerUsername }}"

{{- if .CABundle }}
sendStatus "installing CA bundle"
CA_FILE="$(mktemp -t garm-ca)"
cat > "$CA_FILE" <<'GARM_CA_EOF'
{{ .CABundle }}
GARM_CA_EOF
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$CA_FILE" || fail "failed to trust CA bundle"
rm -f "$CA_FILE"
{{- end }}

if [ ! -x "$RUN_HOME/run.sh" ]; then
	sendStatus "downloading tools from {{ .DownloadURL }}"
	ARCHIVE="$HOME/{{ .FileName }}"
	if [ -n "{{ .TempDownloadToken }}" ]; then
		curl --retry 5 --retry-delay 5 --retry-connrefused --fail -sL -H @<(printf 'Authorization: Bearer %s' "{{ .TempDownloadToken }}") -o "$ARCHIVE" "{{ .DownloadURL }}" || fail "failed to download tools"
	else
		curl --retry 5 --retry-delay 5 --retry-connrefused --fail -sL -o "$ARCHIVE" "{{ .DownloadURL }}" || fail "failed to download tools"
	fi
	{{- with index .ExtraContext "sha256" }}
	echo "{{ . }}  $ARCHIVE" | shasum -a 256 -c - >/dev/null || fail "runner archive checksum mismatch"
	{{- end }}
	mkdir -p "$RUN_HOME" || fail "failed to create actions-runner folder"
	sendStatus "extracting runner"
	tar xzf "$ARCHIVE" -C "$RUN_HOME" || fail "failed to extract runner"
	rm -f "$ARCHIVE"
else
	sendStatus "using cached runner found in $RUN_HOME"
fi
cd "$RUN_HOME"

sendStatus "configuring runner"
{{- if .UseJITConfig }}
getFile() { gcurl -X GET -H 'Accept: application/json' "${METADATA_URL}/$1" -o "$2"; }
getFile credentials/runner .runner || fail "failed to get runner file"
getFile credentials/credentials .credentials || fail "failed to get credentials file"
getFile credentials/credentials_rsaparams .credentials_rsaparams || fail "failed to get credentials_rsaparams file"
chmod 600 .runner .credentials .credentials_rsaparams
{{- else }}
GITHUB_TOKEN="$(gcurl -X GET -H 'Accept: application/json' "${METADATA_URL}/runner-registration-token/")" || fail "failed to get registration token"
./config.sh --unattended --url "{{ .RepoURL }}" --token "$GITHUB_TOKEN" {{ if .GitHubRunnerGroup }}--runnergroup "{{ .GitHubRunnerGroup }}" {{ end }}--name "{{ .RunnerName }}" --labels "{{ .RunnerLabels }}" --no-default-labels --ephemeral >/dev/null || fail "failed to configure runner"
unset GITHUB_TOKEN
{{- end }}

sendStatus "starting runner"
nohup ./run.sh >"$HOME/runner.log" 2>&1 </dev/null &
RUNNER_PID=$!
sleep 3
kill -0 "$RUNNER_PID" 2>/dev/null || fail "runner exited right after start"

AGENT_ID="$(grep -o '"agentId" *: *[0-9]*' .runner | tr -dc 0-9 || true)"
systemInfo "${AGENT_ID:-null}"
success "runner successfully installed" "${AGENT_ID:-null}"
}
main </dev/null
`

// SelectTools returns the macOS arm64 runner download from the tool list.
func SelectTools(tools []params.RunnerApplicationDownload) (params.RunnerApplicationDownload, error) {
	for _, t := range tools {
		if t.GetOS() == "osx" && t.GetArchitecture() == "arm64" {
			return t, nil
		}
	}
	return params.RunnerApplicationDownload{}, fmt.Errorf("no osx/arm64 runner download in the tools list")
}

// canonicalCA parses a PEM bundle and returns it re-encoded, so nothing but
// base64 and fixed header lines can reach the heredoc.
func canonicalCA(bundle []byte) (string, error) {
	var out bytes.Buffer
	rest := bundle
	n := 0
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			return "", fmt.Errorf("CA bundle: unexpected PEM block %q", blk.Type)
		}
		if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
			return "", fmt.Errorf("CA bundle: %w", err)
		}
		// EncodeToMemory cannot fail for a header-less block; there is no
		// error path to guard.
		out.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: blk.Bytes}))
		n++
	}
	if n == 0 || len(bytes.TrimSpace(rest)) != 0 {
		return "", fmt.Errorf("CA bundle: not a clean PEM certificate bundle")
	}
	return strings.TrimRight(out.String(), "\n"), nil
}

// RenderBootstrap validates every field of the (untrusted) bootstrap
// parameters and renders the guest script.
func RenderBootstrap(bp params.BootstrapInstance, guestUser string) ([]byte, error) {
	tool, err := SelectTools(bp.Tools)
	if err != nil {
		return nil, err
	}
	if err := safe.VMName(bp.Name); err != nil {
		return nil, err
	}
	if err := safe.HTTPURL("download url", tool.GetDownloadURL()); err != nil {
		return nil, err
	}
	if err := safe.FileName(tool.GetFilename()); err != nil {
		return nil, err
	}
	if t := tool.GetTempDownloadToken(); t != "" {
		if err := safe.Token(t); err != nil {
			return nil, err
		}
	}
	extra := map[string]string{}
	if s := tool.GetSHA256Checksum(); s != "" {
		if err := safe.SHA256(s); err != nil {
			return nil, err
		}
		extra["sha256"] = strings.ToLower(s)
	}
	if err := safe.HTTPURL("metadata url", bp.MetadataURL); err != nil {
		return nil, err
	}
	if err := safe.HTTPURL("callback url", bp.CallbackURL); err != nil {
		return nil, err
	}
	if err := safe.Token(bp.InstanceToken); err != nil {
		return nil, fmt.Errorf("instance token: %w", err)
	}
	if !bp.JitConfigEnabled {
		if err := safe.HTTPURL("repo url", bp.RepoURL); err != nil {
			return nil, err
		}
	}
	if bp.GitHubRunnerGroup != "" {
		if err := safe.Label(bp.GitHubRunnerGroup); err != nil {
			return nil, err
		}
	}
	if len(bp.Labels) > 64 {
		return nil, fmt.Errorf("too many labels")
	}
	for _, l := range bp.Labels {
		if err := safe.Label(l); err != nil {
			return nil, err
		}
	}
	ca := ""
	if len(bp.CACertBundle) > 0 {
		if ca, err = canonicalCA(bp.CACertBundle); err != nil {
			return nil, err
		}
	}
	ip := cloudconfig.InstallRunnerParams{
		FileName:          tool.GetFilename(),
		DownloadURL:       tool.GetDownloadURL(),
		TempDownloadToken: tool.GetTempDownloadToken(),
		MetadataURL:       bp.MetadataURL,
		RunnerUsername:    guestUser,
		RunnerGroup:       "staff",
		RepoURL:           bp.RepoURL,
		RunnerName:        bp.Name,
		RunnerLabels:      strings.Join(bp.Labels, ","),
		CallbackURL:       bp.CallbackURL,
		CallbackToken:     bp.InstanceToken,
		GitHubRunnerGroup: bp.GitHubRunnerGroup,
		CABundle:          ca,
		ExtraContext:      extra,
		UseJITConfig:      bp.JitConfigEnabled,
		// EnableBootDebug is deliberately not forwarded: bash -x would echo
		// the tokens into the stderr we may log.
	}
	return cloudconfig.InstallRunnerScript(ip, params.Darwin, darwinTemplate)
}
