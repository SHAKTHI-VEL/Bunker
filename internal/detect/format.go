// Package detect identifies backup layers and dump formats by magic bytes,
// never by file extension.
package detect

// Format is a layer or dump format found at the start of a backup stream.
type Format string

// Magic bytes at the start of each stream, as the formats define them. A
// stream that matches none of the layers or PostgresCustom is treated as plain
// SQL, because plain SQL has no signature.
const (
	MagicAge            = "age-encryption.org/v1"
	MagicGzip           = "\x1f\x8b"
	MagicZstd           = "\x28\xb5\x2f\xfd"
	MagicPostgresCustom = "PGDMP"            // start of every pg_dump -Fc archive
	MagicMongoArchive   = "\x6d\xe2\x99\x81" // start of every mongodump --archive (0x8199e26d)
)

// Layers (peeled in order on restore) and dump formats.
const (
	Age            Format = "age"             // age-encryption.org/v1: decrypt first
	Gzip           Format = "gzip"            // 1f 8b
	Zstd           Format = "zstd"            // 28 b5 2f fd
	PostgresCustom Format = "postgres-custom" // PGDMP: restore with pg_restore
	PlainSQL       Format = "plain-sql"       // anything else: restore with psql
	MongoArchive   Format = "mongo-archive"   // restore with mongorestore
)
