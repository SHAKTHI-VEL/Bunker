package main

import (
	"github.com/YOUR_ORG/bunker/internal/compress"
	"github.com/YOUR_ORG/bunker/internal/compress/gzip"
	"github.com/YOUR_ORG/bunker/internal/compress/none"
	"github.com/YOUR_ORG/bunker/internal/compress/zstd"
	"github.com/YOUR_ORG/bunker/internal/config"
	"github.com/YOUR_ORG/bunker/internal/database"
	"github.com/YOUR_ORG/bunker/internal/database/mongodb"
	"github.com/YOUR_ORG/bunker/internal/database/mysql"
	"github.com/YOUR_ORG/bunker/internal/database/postgres"
	"github.com/YOUR_ORG/bunker/internal/executor"
	"github.com/YOUR_ORG/bunker/internal/executor/auto"
	"github.com/YOUR_ORG/bunker/internal/executor/dockerexec"
	"github.com/YOUR_ORG/bunker/internal/executor/dockersidecar"
	"github.com/YOUR_ORG/bunker/internal/executor/kubeexec"
	"github.com/YOUR_ORG/bunker/internal/executor/local"
	"github.com/YOUR_ORG/bunker/internal/storage"
	storageazure "github.com/YOUR_ORG/bunker/internal/storage/azure"
	storagegcs "github.com/YOUR_ORG/bunker/internal/storage/gcs"
	storagelocal "github.com/YOUR_ORG/bunker/internal/storage/local"
	storages3 "github.com/YOUR_ORG/bunker/internal/storage/s3"
	storagesftp "github.com/YOUR_ORG/bunker/internal/storage/sftp"
)

// registerBackends makes the concrete implementations available by name.
// This is the only place that imports them, so internal/cli stays generic.
func registerBackends() {
	database.Register(postgres.Type, postgres.Factory)
	database.Register(mysql.Type, mysql.Factory)
	database.Register(mysql.TypeMariaDB, mysql.Factory)
	database.Register(mongodb.Type, mongodb.Factory)

	storage.Register("local", storagelocal.Factory)
	storage.Register("s3", storages3.Factory)
	storage.Register("azure", storageazure.Factory)
	storage.Register("gcs", storagegcs.Factory)
	storage.Register("sftp", storagesftp.Factory)

	compress.Register(none.New())
	compress.Register(gzip.New())
	compress.Register(zstd.New())

	// "local" resolves full tool paths with internal/pgtools, like auto but
	// without the Docker fallback.
	executor.Register("local", func(cfg config.Executor) (executor.Executor, error) {
		return auto.New(cfg, auto.Deps{Local: local.New(), Name: "local"})
	})
	executor.Register("docker-exec", dockerexec.Factory)
	executor.Register("kube-exec", kubeexec.Factory)
	executor.Register("docker-sidecar", dockersidecar.Factory)
	executor.Register("auto", auto.Factory(auto.Deps{
		Local:   local.New(),
		Sidecar: dockersidecar.Factory,
	}))
}
