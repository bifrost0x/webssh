package config

import (
	"fmt"
	"math/big"
)

const (
	kib = 1024
	mib = 1024 * kib
	gib = 1024 * mib
)

// loadLimits follows config.py from AUDIT_LOG_MAX_BYTES to the connection
// store limits.
func loadLimits(p *parser, c *Config) {
	c.Audit.LogMaxBytes = p.positive("AUDIT_LOG_MAX_BYTES", 10*mib)
	c.Audit.BackupCount = int(p.positive("AUDIT_LOG_BACKUP_COUNT", 5))
	b := &c.Backup
	b.MaxMembers = p.positive("BACKUP_MAX_MEMBERS", 10000)
	b.MaxFileSize = p.positive("BACKUP_MAX_FILE_SIZE", gib)
	b.MaxTotalSize = p.positive("BACKUP_MAX_TOTAL_SIZE", 10*gib)
	b.MaxCompressionRatio = p.positive("BACKUP_MAX_COMPRESSION_RATIO", 200)
	b.MaxManifestSize = p.positive("BACKUP_MAX_MANIFEST_SIZE", 10*mib)
	b.UploadMaxSize = p.positive("BACKUP_UPLOAD_MAX_SIZE", gib)
	b.OperationTimeout = seconds(p.positive("BACKUP_OPERATION_TIMEOUT", 1800))
	b.DownloadTTL = seconds(p.positive("BACKUP_DOWNLOAD_TTL", 600))
	if !p.failed() {
		c.BackupTempDir = pyPath(p.raw("BACKUP_TEMP_DIR", pyTempDir(p.get)+"/webssh-backup-operations"))
		p.record("BACKUP_TEMP_DIR", c.BackupTempDir)
	}
	// BACKUP_RECOVERY_DURABLE is validated for the way back to 3.3; the Go
	// restore keeps its rollback state in the Go directory and does not
	// need it.
	p.flag("BACKUP_RECOVERY_DURABLE", "BACKUP_RECOVERY_DURABLE", "false")

	loadQuotas(p, c)

	c.Files.SFTP.OperationTimeout = seconds(p.positive("SFTP_OPERATION_TIMEOUT", 30))
	c.Files.Transfers.MaxUpload = p.positive("MAX_UPLOAD_SIZE", 5*gib)
	editorMax := p.positiveBig("MAX_EDITOR_FILE_SIZE", big.NewInt(5*mib))
	editorRate := p.boundedBig("EDITOR_SAVE_BYTES_PER_MINUTE", mul(editorMax, 4), editorMax, mul(editorMax, 64))
	c.Files.MaxEditorBytes, c.Files.EditorBytesPerMinute = saturate(editorMax), saturate(editorRate)
	p.record("SOCKETIO_MAX_MESSAGE_SIZE", new(big.Int).Add(mul(editorMax, 6), big.NewInt(64*kib)).String())

	in := &c.Terminal.Input
	in.MaxBytes = int(p.bounded("SSH_INPUT_MAX_BYTES", 128*kib, 4*kib, 256*kib))
	in.SessionBurstBytes = int(p.bounded("SSH_INPUT_SESSION_BURST_BYTES", 256*kib, int64(in.MaxBytes), 2*mib))
	in.SessionBytesPerSecond = int(p.bounded("SSH_INPUT_SESSION_BYTES_PER_SECOND", 256*kib, 4*kib, 2*mib))
	in.UserBurstBytes = int(p.bounded("SSH_INPUT_USER_BURST_BYTES", 512*kib, int64(in.SessionBurstBytes), 4*mib))
	in.UserBytesPerSecond = int(p.bounded("SSH_INPUT_USER_BYTES_PER_SECOND", 512*kib, 4*kib, 4*mib))

	c.Stores.CommandMaxRecords = int(p.bounded("COMMAND_MAX_RECORDS", 500, 10, 2000))
	c.Stores.CommandSetMaxRecords = int(p.bounded("COMMAND_SET_MAX_RECORDS", 500, 10, 2000))
	c.Stores.CommandSetMaxSteps = int(p.bounded("COMMAND_SET_MAX_STEPS", 64, 1, 256))
	c.Stores.CommandOSMaxEntries = int(p.bounded("COMMAND_OS_MAX_ENTRIES", 16, 1, 64))
	commandStore := p.bounded("COMMAND_STORE_MAX_BYTES", 2*mib, 64*kib, 8*mib)
	c.Stores.CommandStoreMaxBytes = int(commandStore)
	c.Stores.CommandConfigMaxBytes = int(p.bounded("COMMAND_CONFIG_MAX_BYTES", 4*mib, commandStore, 16*mib))

	// The path checks of the Python release use min(4096, value).
	c.Files.MaxPathBytes = int(min(p.bounded("FILE_CONTROL_MAX_PATH_BYTES", 4096, 512, 16*kib), 4096))
	p.adminSwitch("SFTP_CHMOD_ENABLED", false)
	c.Files.SFTP.MaxNameBytes = int(p.bounded("REMOTE_FILENAME_MAX_BYTES", 4096, 255, 16*kib))
	c.Files.SFTP.MaxMetadataBytes = int(p.bounded("REMOTE_LISTING_MAX_METADATA_BYTES", 4*mib, 64*kib, 16*mib))
	c.Files.ListingPageSize = int(p.bounded("REMOTE_LISTING_PAGE_SIZE", 500, 50, 1000))
	c.Files.SnapshotTTL = seconds(p.bounded("REMOTE_LISTING_SNAPSHOT_TTL_SECONDS", 60, 10, 300))
	// 32, not the 8 of the Python release: 8 large directories open at
	// once made every other user's listing answer Busy. Each snapshot
	// holds at most REMOTE_LISTING_MAX_METADATA_BYTES.
	c.Files.SnapshotsTotal = int(p.bounded("REMOTE_LISTING_SNAPSHOT_MAX_STATES", 32, 1, 64))
	c.Files.SnapshotsPerUser = int(p.bounded("REMOTE_LISTING_SNAPSHOT_MAX_PER_USER", 4, 1, 8))
	c.Files.SFTP.MaxPacketBytes = int(p.bounded("SFTP_MAX_PACKET_BYTES", mib, 64*kib, 4*mib))
	c.Files.SFTP.MaxHandleBytes = int(p.bounded("SFTP_MAX_HANDLE_BYTES", 16*kib, 256, 64*kib))
	c.Files.ControlBytesPerMin = p.bounded("FILE_CONTROL_BYTES_PER_MINUTE", 2*mib, 64*kib, 16*mib)

	s := &c.Stores
	s.ProfileMaxRecords = int(p.bounded("PROFILE_MAX_RECORDS", 500, 10, 2000))
	s.JumpHostMaxRecords = int(p.bounded("JUMP_HOST_MAX_RECORDS", 100, 10, 1000))
	s.SOCKSProxyMaxRecords = int(p.bounded("SOCKS_PROXY_MAX_RECORDS", 100, 10, 1000))
	s.ConnectionStoreMaxBytes = int(p.bounded("CONNECTION_STORE_MAX_BYTES", 2*mib, 64*kib, 8*mib))
	store := int64(s.ConnectionStoreMaxBytes)
	s.ConnectionConfigMaxBytes = int(p.bounded("CONNECTION_CONFIG_MAX_BYTES", 4*mib, store, 16*mib))
	s.ConnectionStoreRecoveryMaxBytes = int(p.bounded("CONNECTION_STORE_RECOVERY_MAX_BYTES", max(16*mib, store), store, 64*mib))
	records := int64(max(s.ProfileMaxRecords, s.JumpHostMaxRecords, s.SOCKSProxyMaxRecords))
	s.ConnectionStoreRecoveryMaxRecords = int(p.bounded("CONNECTION_STORE_RECOVERY_MAX_RECORDS", max(10_000, records), records, 100_000))
}

// DefaultQuotas are the QUOTA_* limits of an unconfigured installation,
// by quota kind (the names of internal/quota).
func DefaultQuotas() map[string]QuotaLimit {
	return map[string]QuotaLimit{
		"ssh_session":      {Global: 10, PerUser: 5},
		"quick_connection": {Global: 30, PerUser: 10},
		"transfer":         {Global: 8, PerUser: 2},
		"temp_bytes":       {Global: 10 * gib, PerUser: 5 * gib},
		"background_job":   {Global: 4, PerUser: 1},
	}
}

// quickPerUser is the default for one user under a configured global limit.
// An installation that lowered only the global limit when the default for a
// user was 3 still starts.
func quickPerUser(global *big.Int, def int64) int64 {
	if global.Cmp(big.NewInt(def)) > 0 {
		return def
	}
	return max(3, global.Int64()-1)
}

// loadQuotas follows config.py through the quotas and the background
// worker pool.
func loadQuotas(p *parser, c *Config) {
	d := DefaultQuotas()
	q := func(name string, def int64) *big.Int { return p.positiveBig(name, big.NewInt(def)) }
	sshGlobal := q("QUOTA_SSH_SESSION_GLOBAL", d["ssh_session"].Global)
	sshUser := q("QUOTA_SSH_SESSION_PER_USER", d["ssh_session"].PerUser)
	quickGlobal := q("QUOTA_QUICK_CONNECTION_GLOBAL", d["quick_connection"].Global)
	quickUser := q("QUOTA_QUICK_CONNECTION_PER_USER", quickPerUser(quickGlobal, d["quick_connection"].PerUser))
	transferGlobal := q("QUOTA_TRANSFER_GLOBAL", d["transfer"].Global)
	transferUser := q("QUOTA_TRANSFER_PER_USER", d["transfer"].PerUser)
	tempGlobal := q("QUOTA_TEMP_BYTES_GLOBAL", d["temp_bytes"].Global)
	tempUser := q("QUOTA_TEMP_BYTES_PER_USER", d["temp_bytes"].PerUser)
	jobGlobal := q("QUOTA_BACKGROUND_JOB_GLOBAL", d["background_job"].Global)
	jobUser := q("QUOTA_BACKGROUND_JOB_PER_USER", d["background_job"].PerUser)
	quotaPair(p, "SSH_SESSION", sshGlobal, sshUser, true)
	quotaPair(p, "QUICK_CONNECTION", quickGlobal, quickUser, true)
	quotaPair(p, "TRANSFER", transferGlobal, transferUser, true)
	quotaPair(p, "TEMP_BYTES", tempGlobal, tempUser, false)
	quotaPair(p, "BACKGROUND_JOB", jobGlobal, jobUser, false)
	if p.failed() {
		return
	}
	c.Quotas = map[string]QuotaLimit{
		"ssh_session":      quotaLimit(sshGlobal, sshUser),
		"quick_connection": quotaLimit(quickGlobal, quickUser),
		"transfer":         quotaLimit(transferGlobal, transferUser),
		"temp_bytes":       quotaLimit(tempGlobal, tempUser),
		"background_job":   quotaLimit(jobGlobal, jobUser),
	}
	p.record("MAX_SESSIONS", sshGlobal.String())

	cleanup := int64(8)
	if pyIsTrue(p.raw("LDAP_ENABLED", "false")) {
		cleanup++
	}
	if pyIsTrue(p.raw("SMB_ENABLED", "false")) {
		cleanup++
	}
	const workersMax = 128
	minimum := new(big.Int).Add(big.NewInt(cleanup), sshGlobal)
	minimum.Add(minimum, jobGlobal)
	p.record("BACKGROUND_CLEANUP_JOBS", fmt.Sprint(cleanup))
	p.record("BACKGROUND_WORKERS_MIN", minimum.String())
	if minimum.Cmp(big.NewInt(workersMax)) > 0 {
		p.fail(configError("QUOTA_SSH_SESSION_GLOBAL", "CONFIGURATION ERROR: QUOTA_SSH_SESSION_GLOBAL plus QUOTA_BACKGROUND_JOB_GLOBAL exceeds the supported background worker capacity"))
		return
	}
	workersMin := minimum.Int64()
	workers := p.positive("BACKGROUND_WORKERS", workersMin)
	if p.failed() {
		return
	}
	if workers < workersMin {
		p.warn(WarnPython, "BACKGROUND_WORKERS", "BACKGROUND_WORKERS=%d is below the required minimum of %d; using %d.", workers, workersMin, workersMin)
		workers = workersMin
	}
	if workers > workersMax {
		p.fail(configError("BACKGROUND_WORKERS", fmt.Sprintf("CONFIGURATION ERROR: BACKGROUND_WORKERS must be between %d and %d", workersMin, workersMax)))
		return
	}
	p.record("BACKGROUND_WORKERS", fmt.Sprint(workers))
	grace := p.positive("RUNTIME_SHUTDOWN_GRACE_SECONDS", 5)
	if !p.failed() && grace > 30 {
		p.fail(configError("RUNTIME_SHUTDOWN_GRACE_SECONDS", "CONFIGURATION ERROR: RUNTIME_SHUTDOWN_GRACE_SECONDS must be between 1 and 30"))
		return
	}
	c.ShutdownGrace = seconds(grace)
}

func mul(v *big.Int, n int64) *big.Int { return new(big.Int).Mul(v, big.NewInt(n)) }

// quotaLimit saturates a validated pair; a per-user limit below the
// global one stays below it when both exceed int64.
func quotaLimit(global, perUser *big.Int) QuotaLimit {
	l := QuotaLimit{Global: saturate(global), PerUser: saturate(perUser)}
	if l.PerUser == l.Global && perUser.Cmp(global) < 0 {
		l.PerUser--
	}
	return l
}

func quotaPair(p *parser, kind string, global, perUser *big.Int, fair bool) {
	if p.failed() {
		return
	}
	if cmp := perUser.Cmp(global); cmp > 0 || fair && cmp == 0 {
		relation := "at most"
		if fair {
			relation = "below"
		}
		p.fail(configError("QUOTA_"+kind+"_PER_USER", fmt.Sprintf("CONFIGURATION ERROR: QUOTA_%s_PER_USER must be %s QUOTA_%s_GLOBAL", kind, relation, kind)))
	}
}
