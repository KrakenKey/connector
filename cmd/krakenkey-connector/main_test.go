package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/krakenkey/connector/internal/fakekk"
)

func TestVersion(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"version"}, &out, &errOut); code != exitOK {
		t.Fatalf("exit %d", code)
	}
	if !strings.HasPrefix(out.String(), "krakenkey-connector dev (") {
		t.Errorf("output %q", out.String())
	}
}

func TestUsageErrors(t *testing.T) {
	cases := map[string][]string{
		"no command":         nil,
		"unknown command":    {"deploy"},
		"force without once": {"run", "--force"},
		"cert without once":  {"run", "--cert", "5"},
		"bad flag":           {"run", "--nope"},
		"bad log format":     {"run", "--once", "--log-format", "xml"},
		"extra args":         {"run", "--once", "now"},
		"missing config":     {"run", "--once", "--config", "/does/not/exist.yaml"},
		"validate bad flag":  {"validate", "--nope"},
		"validate log level": {"validate", "--log-level", "loud"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if code := run(args, &out, &errOut); code != exitUsage {
				t.Errorf("exit %d, want %d; stderr %s", code, exitUsage, errOut.String())
			}
		})
	}
}

func writeConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	cfg := `
data_dir: ` + filepath.Join(dir, "data") + `
certificates:
  - id: 7
    names: [api.example.com]
    targets:
      - { label: hook, plugin: exec, command: [/bin/true] }
`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunNeedsAPIKey(t *testing.T) {
	t.Setenv("KK_API_KEY", "")
	t.Setenv("KK_API_URL", "")
	var out, errOut bytes.Buffer
	code := run([]string{"run", "--once", "--config", writeConfig(t)}, &out, &errOut)
	if code != exitUsage || !strings.Contains(errOut.String(), "no API key") {
		t.Errorf("exit %d, stderr %s", code, errOut.String())
	}
}

func TestRunCertMustBeConfigured(t *testing.T) {
	t.Setenv("KK_API_KEY", "kk_x")
	t.Setenv("KK_API_URL", "")
	var out, errOut bytes.Buffer
	code := run([]string{"run", "--once", "--cert", "99", "--config", writeConfig(t)}, &out, &errOut)
	if code != exitUsage || !strings.Contains(errOut.String(), "--cert is not in the config") {
		t.Errorf("exit %d, stderr %s", code, errOut.String())
	}
}

func TestValidateOffline(t *testing.T) {
	t.Setenv("KK_API_KEY", "kk_should_be_removed")
	t.Setenv("KK_API_URL", "")
	var out, errOut bytes.Buffer
	code := run([]string{"validate", "--offline", "--config", writeConfig(t)}, &out, &errOut)
	if code != exitOK {
		t.Fatalf("exit %d\n%s\n%s", code, out.String(), errOut.String())
	}
	for _, want := range []string{"API key:    not checked (--offline)", "Certificate 7 [api.example.com]", "0 problem(s), 1 warning(s)"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output does not contain %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String()+errOut.String(), "kk_should_be_removed") {
		t.Error("API key printed")
	}
	if os.Getenv("KK_API_KEY") != "" {
		t.Error("KK_API_KEY left in the environment for child processes")
	}
}

func TestValidateInvalidConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	_ = os.WriteFile(path, []byte("certificates: []\n"), 0o600)
	var out, errOut bytes.Buffer
	if code := run([]string{"validate", "--config", path}, &out, &errOut); code != exitFailed {
		t.Errorf("exit %d", code)
	}
	if !strings.Contains(out.String(), "INVALID") {
		t.Errorf("output %q", out.String())
	}
}

func TestAPIKeySources(t *testing.T) {
	t.Setenv("KK_API_KEY", "kk_from_env")
	t.Setenv("KK_API_KEY_FILE", "")
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	key, src, err := loadAPIKey(nil)
	if err != nil || key != "kk_from_env" || src != "KK_API_KEY" {
		t.Errorf("env: %q %q %v", key, src, err)
	}
	if os.Getenv("KK_API_KEY") != "" {
		t.Error("KK_API_KEY left in the environment")
	}

	dir := t.TempDir()
	cred := filepath.Join(dir, "kk_api_key")
	_ = os.WriteFile(cred, []byte("kk_from_credential\n"), 0o400)
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	t.Setenv("KK_API_KEY", "kk_from_env")
	key, src, err = loadAPIKey(nil)
	if err != nil || key != "kk_from_credential" || !strings.Contains(src, cred) {
		t.Errorf("credential: %q %q %v", key, src, err)
	}

	file := filepath.Join(t.TempDir(), "key")
	_ = os.WriteFile(file, []byte(" kk_from_file "), 0o600)
	t.Setenv("KK_API_KEY_FILE", file)
	key, _, err = loadAPIKey(nil)
	if err != nil || key != "kk_from_file" {
		t.Errorf("file: %q %v", key, err)
	}

	_ = os.Chmod(file, 0o644)
	if _, _, err := loadAPIKey(nil); err == nil || !strings.Contains(err.Error(), "readable by other users") {
		t.Errorf("world-readable key file: %v", err)
	}
	t.Setenv("KK_API_KEY_FILE", filepath.Join(dir, "missing"))
	if _, _, err := loadAPIKey(nil); err == nil {
		t.Error("missing key file accepted")
	}
}

func TestRunOnceExitCodes(t *testing.T) {
	cases := map[string]struct {
		status int
		header map[string]string
		want   int
	}{
		"certificate error": {http.StatusNotFound, nil, exitFailed},
		"key rejected":      {http.StatusUnauthorized, nil, exitAuth},
		"rate limited":      {http.StatusTooManyRequests, map[string]string{"Retry-After": "86400"}, exitRateLimit},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				for k, v := range c.header {
					w.Header().Set(k, v)
				}
				w.WriteHeader(c.status)
				_, _ = w.Write([]byte(`{"statusCode":` + strconv.Itoa(c.status) + `,"message":"x"}`))
			}))
			defer srv.Close()
			t.Setenv("KK_API_KEY", "kk_test")
			t.Setenv("KK_API_KEY_FILE", "")
			t.Setenv("CREDENTIALS_DIRECTORY", "")
			t.Setenv("KK_API_URL", srv.URL)
			var out, errOut bytes.Buffer
			code := run([]string{"run", "--once", "--config", writeConfig(t)}, &out, &errOut)
			if code != c.want {
				t.Errorf("exit %d, want %d\n%s", code, c.want, errOut.String())
			}
		})
	}
}

// enrollEnv clears every credential variable and points the API at srv.
func enrollEnv(t *testing.T, srv *fakekk.Server) {
	t.Helper()
	for _, v := range []string{"KK_API_KEY", "KK_API_KEY_FILE", "CREDENTIALS_DIRECTORY",
		"KK_ENROLLMENT_TOKEN", "KK_ENROLLMENT_TOKEN_FILE"} {
		t.Setenv(v, "")
	}
	t.Setenv("KK_API_URL", srv.URL)
}

// certsNeedConnectorKey answers certificate requests with 404 when the
// bearer is a key the fake issued to a connector, and 401 otherwise.
func certsNeedConnectorKey(srv *fakekk.Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if srv.Authorized(r) == "" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"statusCode":401,"message":"Invalid API key"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"statusCode":404,"message":"Certificate not found"}`))
	})
}

// connectorID reads the enrolled connector id from the data dir.
func connectorID(t *testing.T, dataDir string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dataDir, "identity", "connector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var meta struct {
		ConnectorID string `json:"connector_id"`
	}
	if err := json.Unmarshal(data, &meta); err != nil || meta.ConnectorID == "" {
		t.Fatalf("connector.json: %v", err)
	}
	return meta.ConnectorID
}

func enrollOK(t *testing.T, srv *fakekk.Server, cfg string) string {
	t.Helper()
	srv.AddEnrollmentToken("kkce_cmd_token_0123456789abcdef", "edge-1")
	t.Setenv("KK_ENROLLMENT_TOKEN", "kkce_cmd_token_0123456789abcdef")
	var out, errOut bytes.Buffer
	if code := run([]string{"enroll", "--config", cfg}, &out, &errOut); code != exitOK {
		t.Fatalf("enroll: exit %d\n%s", code, errOut.String())
	}
	return out.String()
}

func TestEnrollCommand(t *testing.T) {
	srv := fakekk.New(t)
	enrollEnv(t, srv)
	cfg := writeConfig(t)
	var out, errOut bytes.Buffer

	// No token.
	if code := run([]string{"enroll", "--config", cfg}, &out, &errOut); code != exitUsage || !strings.Contains(errOut.String(), "no enrollment token") {
		t.Errorf("no token: exit %d\n%s", code, errOut.String())
	}
	// Not an enrollment token.
	t.Setenv("KK_ENROLLMENT_TOKEN", "kk_api_key_by_mistake")
	errOut.Reset()
	if code := run([]string{"enroll", "--config", cfg}, &out, &errOut); code != exitUsage || strings.Contains(errOut.String(), "by_mistake") {
		t.Errorf("API key as token: exit %d\n%s", code, errOut.String())
	}
	// A token file other users can read.
	tokenFile := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(tokenFile, []byte("kkce_file_token_0123456789\n"), 0o644)
	t.Setenv("KK_ENROLLMENT_TOKEN_FILE", tokenFile)
	errOut.Reset()
	if code := run([]string{"enroll", "--config", cfg}, &out, &errOut); code != exitUsage || !strings.Contains(errOut.String(), "readable by other users") {
		t.Errorf("world-readable token file: exit %d\n%s", code, errOut.String())
	}
	// A token KrakenKey does not know.
	_ = os.Chmod(tokenFile, 0o600)
	errOut.Reset()
	if code := run([]string{"enroll", "--config", cfg}, &out, &errOut); code != exitAuth || strings.Contains(errOut.String(), "kkce_file_token") {
		t.Errorf("unknown token: exit %d\n%s", code, errOut.String())
	}
	// The file wins over the environment, and the token works once.
	srv.AddEnrollmentToken("kkce_file_token_0123456789", "edge-file")
	t.Setenv("KK_ENROLLMENT_TOKEN", "kkce_env_token_0123456789")
	out.Reset()
	errOut.Reset()
	if code := run([]string{"enroll", "--config", cfg}, &out, &errOut); code != exitOK {
		t.Fatalf("enroll: exit %d\n%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), `Enrolled as connector "edge-file" (id `) {
		t.Errorf("output %q", out.String())
	}
	if os.Getenv("KK_ENROLLMENT_TOKEN") != "" {
		t.Error("KK_ENROLLMENT_TOKEN left in the environment")
	}
	if strings.Contains(out.String()+errOut.String(), "kkce_") {
		t.Error("token printed")
	}
	// A second enrollment is refused without --force.
	errOut.Reset()
	if code := run([]string{"enroll", "--config", cfg}, &out, &errOut); code != exitUsage || !strings.Contains(errOut.String(), "already enrolled") {
		t.Errorf("re-enroll: exit %d\n%s", code, errOut.String())
	}
	// --force with a new token keeps a backup.
	srv.AddEnrollmentToken("kkce_file_token_0123456789", "edge-new")
	out.Reset()
	if code := run([]string{"enroll", "--force", "--config", cfg}, &out, &errOut); code != exitOK || !strings.Contains(out.String(), "Kept the previous identity file") {
		t.Errorf("forced re-enroll: exit %d\n%s\n%s", code, out.String(), errOut.String())
	}
}

func TestRunWithIdentity(t *testing.T) {
	srv := fakekk.New(t)
	srv.Fallback = certsNeedConnectorKey(srv)
	enrollEnv(t, srv)
	cfg := writeConfig(t)
	enrollOK(t, srv, cfg)

	t.Setenv("KK_API_KEY", "kk_ignored_because_enrolled")
	var out, errOut bytes.Buffer
	// The fake has no certificate 7, so the pass fails with 404 after
	// authenticating with a connector-issued key (a 401 would exit 3).
	if code := run([]string{"run", "--once", "--config", cfg}, &out, &errOut); code != exitFailed {
		t.Errorf("exit %d\n%s", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "the API key is ignored") {
		t.Errorf("no warning about the ignored API key:\n%s", errOut.String())
	}
	if strings.Contains(errOut.String(), "kk_ignored") || srv.TokenCalls() != 1 {
		t.Errorf("token calls %d\n%s", srv.TokenCalls(), errOut.String())
	}
}

func TestRunWithRevokedIdentity(t *testing.T) {
	srv := fakekk.New(t)
	srv.Fallback = certsNeedConnectorKey(srv)
	enrollEnv(t, srv)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	_ = os.WriteFile(cfg, []byte(`
data_dir: `+filepath.Join(dir, "data")+`
certificates:
  - id: 7
    names: [api.example.com]
    targets: [{ label: a, plugin: exec, command: [/bin/true] }]
  - id: 8
    names: [www.example.com]
    targets: [{ label: b, plugin: exec, command: [/bin/true] }]
`), 0o600)
	enrollOK(t, srv, cfg)
	srv.Revoke(connectorID(t, filepath.Join(dir, "data")))

	var out, errOut bytes.Buffer
	if code := run([]string{"run", "--once", "--config", cfg}, &out, &errOut); code != exitIdentity {
		t.Errorf("exit %d, want %d\n%s", code, exitIdentity, errOut.String())
	}
	if n := srv.TokenCalls(); n != 1 {
		t.Errorf("%d token requests after a 401, want 1", n)
	}
	for _, r := range srv.Requests() {
		if strings.Contains(r, "/certs/") {
			t.Errorf("called %s without a key", r)
		}
	}
}

func TestValidateShowsEnrollment(t *testing.T) {
	srv := fakekk.New(t)
	srv.Fallback = certsNeedConnectorKey(srv)
	enrollEnv(t, srv)
	cfg := writeConfig(t)
	var out, errOut bytes.Buffer
	_ = run([]string{"validate", "--offline", "--config", cfg}, &out, &errOut)
	if !strings.Contains(out.String(), "Identity:   not enrolled") {
		t.Errorf("not enrolled:\n%s", out.String())
	}

	enrollOK(t, srv, cfg)
	out.Reset()
	_ = run([]string{"validate", "--config", cfg}, &out, &errOut)
	for _, want := range []string{`Identity:   enrolled as connector "edge-1" (id `, "Token:      exchange works (short-lived key valid until "} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}

	srv.Revoke(connectorID(t, filepath.Join(filepath.Dir(cfg), "data")))
	out.Reset()
	if code := run([]string{"validate", "--config", cfg}, &out, &errOut); code != exitFailed || !strings.Contains(out.String(), "Token:      PROBLEM: token exchange failed") {
		t.Errorf("revoked: exit %d\n%s", code, out.String())
	}
}

func TestRotateIdentityCommand(t *testing.T) {
	srv := fakekk.New(t)
	enrollEnv(t, srv)
	cfg := writeConfig(t)
	var out, errOut bytes.Buffer
	_ = os.MkdirAll(filepath.Join(filepath.Dir(cfg), "data"), 0o700)
	if code := run([]string{"rotate-identity", "--config", cfg}, &out, &errOut); code != exitUsage || !strings.Contains(errOut.String(), "not enrolled") {
		t.Errorf("not enrolled: exit %d\n%s", code, errOut.String())
	}
	enrollOK(t, srv, cfg)
	keyPath := filepath.Join(filepath.Dir(cfg), "data", "identity", "identity.key")
	before, _ := os.ReadFile(keyPath)
	out.Reset()
	if code := run([]string{"rotate-identity", "--config", cfg}, &out, &errOut); code != exitOK {
		t.Fatalf("rotate: exit %d\n%s", code, errOut.String())
	}
	after, _ := os.ReadFile(keyPath)
	if bytes.Equal(before, after) || srv.RotateCalls() != 1 || !strings.Contains(out.String(), "Rotated the identity key") {
		t.Errorf("rotation: %d calls, output %q", srv.RotateCalls(), out.String())
	}
	if strings.Contains(out.String()+errOut.String(), "PRIVATE KEY") {
		t.Error("key printed")
	}
	// The rotated identity still gets tokens.
	out.Reset()
	if code := run([]string{"validate", "--config", cfg}, &out, &errOut); !strings.Contains(out.String(), "exchange works") {
		t.Errorf("after rotation: exit %d\n%s", code, out.String())
	}
}

func TestRunReportsStatusWhenEnrolled(t *testing.T) {
	srv := fakekk.New(t)
	srv.Fallback = certsNeedConnectorKey(srv)
	enrollEnv(t, srv)
	cfg := writeConfig(t)

	// With a plain API key, nothing is reported.
	srv.Fallback = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	t.Setenv("KK_API_KEY", "kk_plain_key_for_test")
	var out, errOut bytes.Buffer
	_ = run([]string{"run", "--once", "--log-level", "debug", "--config", cfg}, &out, &errOut)
	if len(srv.Reports()) != 0 || !strings.Contains(errOut.String(), "not enrolled") {
		t.Errorf("reported without enrollment\n%s", errOut.String())
	}

	srv.Fallback = certsNeedConnectorKey(srv)
	t.Setenv("KK_API_KEY", "")
	enrollOK(t, srv, cfg)
	errOut.Reset()
	// Certificate 7 does not exist, so the pass fails; the report still goes out.
	if code := run([]string{"run", "--once", "--config", cfg}, &out, &errOut); code != exitFailed {
		t.Fatalf("exit %d\n%s", code, errOut.String())
	}
	reports := srv.Reports()
	if len(reports) != 1 {
		t.Fatalf("%d reports\n%s", len(reports), errOut.String())
	}
	var rep struct {
		Version, OS, Arch string
		Certificates      []struct {
			CertificateID int
			Targets       []struct{ Label, State, Error string }
		}
	}
	_ = json.Unmarshal(reports[0], &rep)
	if rep.Version != "dev" || len(rep.Certificates) != 1 || rep.Certificates[0].CertificateID != 7 {
		t.Fatalf("report %s", reports[0])
	}
	tg := rep.Certificates[0].Targets
	if len(tg) != 1 || tg[0].Label != "hook" || tg[0].State != "pending" || !strings.Contains(tg[0].Error, "not found") {
		t.Errorf("targets %+v", tg)
	}

	// Certificates the connector may not manage are named in a warning.
	srv.RejectCertificateIDs = map[int]bool{7: true}
	errOut.Reset()
	if code := run([]string{"run", "--once", "--config", cfg}, &out, &errOut); code != exitFailed {
		t.Errorf("exit %d with a rejected certificate\n%s", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "not allowed to manage them") || !strings.Contains(errOut.String(), "certificate_ids=[7]") {
		t.Errorf("no warning about the rejected certificate\n%s", errOut.String())
	}

	// An empty 204 answer is still success.
	srv.RejectCertificateIDs, srv.ReportNoContent = nil, true
	errOut.Reset()
	_ = run([]string{"run", "--once", "--config", cfg}, &out, &errOut)
	if strings.Contains(errOut.String(), "could not report") || strings.Contains(errOut.String(), "not allowed to manage") {
		t.Errorf("204 treated as a failure\n%s", errOut.String())
	}
	if n := len(srv.Reports()); n != 3 {
		t.Errorf("%d reports, want 3", n)
	}

	// A report KrakenKey refuses does not change the exit code.
	srv.ReportStatus = http.StatusInternalServerError
	errOut.Reset()
	if code := run([]string{"run", "--once", "--config", cfg}, &out, &errOut); code != exitFailed {
		t.Errorf("exit %d after a failed report\n%s", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "could not report deployment status") {
		t.Errorf("no warning\n%s", errOut.String())
	}
}

// writeConfigWith writes a config with a Key Vault certificate whose plugin
// is not installed, next to certificate 7, and extra lines in the
// krakenkey block.
func writeConfigWith(t *testing.T, krakenkey string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	cfg := `
krakenkey: {` + krakenkey + `}
data_dir: ` + filepath.Join(dir, "data") + `
plugins:
  azure-keyvault: { path: /nonexistent/krakenkey-connector-plugin-azure-keyvault }
certificates:
  - id: 7
    names: [api.example.com]
    targets:
      - { label: hook, plugin: exec, command: [/bin/true, secret-arg], env: { TOKEN: secret-env } }
  - id: 8
    names: [www.example.com]
    key_store: { plugin: azure-keyvault, vault: kv-prod, certificate_name: www }
    targets:
      - label: web
        plugin: file
        dir: /etc/nginx/certs
        files: { fullchain: site.pem, key: site.key }
        owner: secret-owner
        then: { exec: [/usr/sbin/nginx, -s, reload] }
`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunSharesConfigWhenEnrolled(t *testing.T) {
	srv := fakekk.New(t)
	enrollEnv(t, srv)
	cfg := writeConfigWith(t, "")

	// With a plain API key, nothing is shared.
	srv.Fallback = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	t.Setenv("KK_API_KEY", "kk_plain_key_for_test")
	var out, errOut bytes.Buffer
	_ = run([]string{"run", "--once", "--config", cfg}, &out, &errOut)
	for _, r := range srv.Requests() {
		if strings.Contains(r, "/connectors/config") {
			t.Errorf("API key mode sent %s", r)
		}
	}

	srv.Fallback = certsNeedConnectorKey(srv)
	t.Setenv("KK_API_KEY", "")
	enrollOK(t, srv, cfg)
	errOut.Reset()
	if code := run([]string{"run", "--once", "--log-level", "debug", "--config", cfg}, &out, &errOut); code != exitFailed {
		t.Fatalf("exit %d\n%s", code, errOut.String())
	}
	sums := srv.ConfigSummaries()
	if len(sums) != 1 || !strings.Contains(errOut.String(), "config summary sent") {
		t.Fatalf("%d summaries\n%s", len(sums), errOut.String())
	}
	if strings.Contains(string(sums[0]), "secret") {
		t.Errorf("summary leaks settings: %s", sums[0])
	}
	var sum struct {
		Version              string
		CheckIntervalSeconds int
		Plugins              []struct {
			Name, Source string
			Version      *string
		}
		Certificates []struct {
			CertificateID int
			KeyStore      struct {
				Plugin   string
				Settings map[string]any
			}
			Targets []struct {
				Label, Plugin string
				RunsCommand   bool
				Settings      map[string]any
			}
		}
	}
	_ = json.Unmarshal(sums[0], &sum)
	if sum.Version != "dev" || sum.CheckIntervalSeconds != 6*3600 || len(sum.Plugins) != 4 || len(sum.Certificates) != 2 {
		t.Fatalf("summary %s", sums[0])
	}
	if p := sum.Plugins[0]; p.Name != "azure-keyvault" || p.Source != "path" || p.Version != nil {
		t.Errorf("plugin %+v", p)
	}
	// Certificate 8's key store plugin does not start; its configured
	// targets are summarized.
	c8 := sum.Certificates[1]
	if c8.CertificateID != 8 || c8.KeyStore.Settings["vault"] != "kv-prod" || len(c8.Targets) != 1 ||
		!c8.Targets[0].RunsCommand || c8.Targets[0].Settings["fullchain"] != "site.pem" || len(c8.Targets[0].Settings) != 3 {
		t.Errorf("certificate 8 %s", sums[0])
	}

	// An older KrakenKey without the route: no warning, same exit code.
	srv.ConfigStatus = http.StatusNotFound
	errOut.Reset()
	if code := run([]string{"run", "--once", "--log-level", "debug", "--config", cfg}, &out, &errOut); code != exitFailed {
		t.Errorf("exit %d\n%s", code, errOut.String())
	}
	if strings.Contains(errOut.String(), "could not send the config summary") || !strings.Contains(errOut.String(), "does not store config summaries") {
		t.Errorf("missing route\n%s", errOut.String())
	}

	// Other failures are warnings and leave the exit code alone.
	srv.ConfigStatus = http.StatusInternalServerError
	errOut.Reset()
	if code := run([]string{"run", "--once", "--config", cfg}, &out, &errOut); code != exitFailed {
		t.Errorf("exit %d\n%s", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "could not send the config summary") {
		t.Errorf("no warning\n%s", errOut.String())
	}
}

func TestRunWithShareConfigOff(t *testing.T) {
	srv := fakekk.New(t)
	srv.Fallback = certsNeedConnectorKey(srv)
	enrollEnv(t, srv)
	cfg := writeConfigWith(t, "share_config: false")
	enrollOK(t, srv, cfg)
	var out, errOut bytes.Buffer
	if code := run([]string{"run", "--once", "--config", cfg}, &out, &errOut); code != exitFailed {
		t.Fatalf("exit %d\n%s", code, errOut.String())
	}
	if calls := srv.ConfigCalls(); len(calls) != 1 || calls[0] != http.MethodDelete || len(srv.ConfigSummaries()) != 0 {
		t.Errorf("calls %v", calls)
	}
	// A failed delete is not even a warning.
	srv.ConfigStatus = http.StatusInternalServerError
	errOut.Reset()
	if code := run([]string{"run", "--once", "--config", cfg}, &out, &errOut); code != exitFailed || strings.Contains(errOut.String(), "config summary") {
		t.Errorf("exit %d\n%s", code, errOut.String())
	}
}

func TestIdentityMovesToP384AfterKrakenKeyUpgrade(t *testing.T) {
	srv := fakekk.New(t)
	srv.Fallback = certsNeedConnectorKey(srv)
	srv.Legacy = true // KrakenKey before ECDSA P-384 identity keys
	enrollEnv(t, srv)
	cfg := writeConfig(t)
	dataDir := filepath.Join(filepath.Dir(cfg), "data")

	srv.AddEnrollmentToken("kkce_cmd_token_0123456789abcdef", "edge-1")
	t.Setenv("KK_ENROLLMENT_TOKEN", "kkce_cmd_token_0123456789abcdef")
	var out, errOut bytes.Buffer
	if code := run([]string{"enroll", "--config", cfg}, &out, &errOut); code != exitOK {
		t.Fatalf("enroll: exit %d\n%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "key Ed25519") || !strings.Contains(errOut.String(), "does not support ECDSA P-384") {
		t.Errorf("fallback enrollment:\n%s\n%s", out.String(), errOut.String())
	}
	id := connectorID(t, dataDir)

	// The connector keeps running on Ed25519 while KrakenKey is older.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"run", "--once", "--config", cfg}, &out, &errOut); code != exitFailed {
		t.Fatalf("run: exit %d\n%s", code, errOut.String())
	}
	if srv.RotateCalls() != 0 || srv.Connector(id).KeyAlgorithm != fakekk.AlgEd25519 {
		t.Fatal("rotated against an older KrakenKey")
	}

	// After KrakenKey is upgraded, the next run moves the key, and validate
	// (read-only) shows it.
	srv.Legacy = false
	errOut.Reset()
	if code := run([]string{"run", "--once", "--config", cfg}, &out, &errOut); code != exitFailed {
		t.Fatalf("run after the upgrade: exit %d\n%s", code, errOut.String())
	}
	if srv.RotateCalls() != 1 || srv.Connector(id).KeyAlgorithm != fakekk.AlgECDSAP384 {
		t.Fatalf("%d rotations, server key %s\n%s", srv.RotateCalls(), srv.Connector(id).KeyAlgorithm, errOut.String())
	}
	if strings.Contains(errOut.String(), "PRIVATE KEY") {
		t.Error("key printed")
	}
	out.Reset()
	if code := run([]string{"validate", "--config", cfg}, &out, &errOut); !strings.Contains(out.String(), "key ECDSA P-384") ||
		!strings.Contains(out.String(), "exchange works") {
		t.Errorf("validate after the move: exit %d\n%s", code, out.String())
	}
}

func TestRotateIdentityWhenEd25519IsNoLongerAllowed(t *testing.T) {
	srv := fakekk.New(t)
	srv.Legacy = true
	enrollEnv(t, srv)
	cfg := writeConfig(t)
	enrollOK(t, srv, cfg)
	id := connectorID(t, filepath.Join(filepath.Dir(cfg), "data"))
	srv.Legacy = false
	srv.NoEd25519 = true

	var out, errOut bytes.Buffer
	if code := run([]string{"rotate-identity", "--config", cfg}, &out, &errOut); code != exitOK {
		t.Fatalf("rotate-identity: exit %d\n%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "to a new ECDSA P-384 key") || srv.Connector(id).KeyAlgorithm != fakekk.AlgECDSAP384 {
		t.Errorf("rotate-identity:\n%s\n%s", out.String(), errOut.String())
	}
}
