package connector

import (
	"context"
	"strings"
	"testing"

	"github.com/krakenkey/connector/internal/config"
	"github.com/krakenkey/connector/pkg/plugin"
)

// A key store written before the default became ecdsa-p384 creates only
// ecdsa-p256 keys; a config that sets no key type keeps working with it.
func TestDefaultKeyTypeFallsBackForOlderPlugins(t *testing.T) {
	cert := vaultCert()
	cert.KeyStore.KeyType, cert.KeyTypeDefaulted = config.DefaultKeyType, true
	job, rep := BuildJob(context.Background(), cert, newVaultResolver())
	if !rep.OK() {
		t.Fatalf("problems: %v %+v", rep.Problems, rep.Targets)
	}
	if job.Cert.KeyStore.KeyType != plugin.KeyTypeECDSAP256 {
		t.Errorf("job key type %s", job.Cert.KeyStore.KeyType)
	}
	if len(rep.Warnings) != 1 || !strings.Contains(rep.Warnings[0], "key store vault cannot use the default ecdsa-p384; using ecdsa-p256") {
		t.Errorf("warnings %q", rep.Warnings)
	}
}

func TestExplicitKeyTypeIsNotChanged(t *testing.T) {
	cert := vaultCert()
	cert.KeyStore.KeyType = plugin.KeyTypeECDSAP384 // set in the config
	job, rep := BuildJob(context.Background(), cert, newVaultResolver())
	if rep.OK() || job.Cert.KeyStore.KeyType != plugin.KeyTypeECDSAP384 {
		t.Fatalf("an explicit key type was changed: %s, problems %+v", job.Cert.KeyStore.KeyType, rep.Targets)
	}
	if !strings.Contains(strings.Join(rep.Targets[0].Problems, "\n"), "key store cannot create ecdsa-p384 keys") {
		t.Errorf("problems %+v", rep.Targets[0].Problems)
	}
}
