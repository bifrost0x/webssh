module github.com/bifrost0x/webssh

go 1.27.5

require (
	github.com/coder/websocket v1.8.16
	github.com/hirochachacha/go-smb2/v2 v2.0.0-20261011164520-7f69f6587832
	github.com/ncruces/go-sqlite3 v0.39.0
	github.com/pkg/sftp v1.13.13
	golang.org/x/crypto v0.61.0
	golang.org/x/crypto/x509roots/fallback v0.0.0-20261209163907-f33c338f61b1
	golang.org/x/oauth2 v0.38.0
	golang.org/x/sys v0.51.0
	golang.org/x/term v0.49.0
)

require (
	github.com/geoffgarside/ber v1.2.0 // indirect
	github.com/kr/fs v0.1.0 // indirect
	github.com/ncruces/go-sqlite3-wasm/v6 v6.8.35500 // indirect
	github.com/ncruces/julianday v1.0.0 // indirect
)

// Shortened, patched fork of go-smb2 v2; see third_party/README.md.
replace github.com/hirochachacha/go-smb2/v2 => ./third_party/go-smb2
