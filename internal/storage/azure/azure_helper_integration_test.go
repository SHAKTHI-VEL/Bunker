//go:build integration

package azure

import (
	"context"
	"testing"

	"gocloud.dev/blob/azureblob"
)

func createContainer(t *testing.T, endpoint, name string) {
	t.Helper()
	opts := azureblob.NewDefaultServiceURLOptions()
	opts.AccountName = azuriteAccount
	opts.IsLocalEmulator, opts.Protocol, opts.StorageDomain = true, "http", endpoint[len("http://"):]
	svc, err := azureblob.NewServiceURL(opts)
	if err != nil {
		t.Fatal(err)
	}
	c, err := azureblob.NewDefaultClient(svc, azureblob.ContainerName(name))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Create(context.Background(), nil); err != nil {
		t.Fatalf("creating container %s: %v", name, err)
	}
}
