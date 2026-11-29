// Package automation runs reviewed workflows (runbooks) on saved SSH
// hosts: the runbook library, the review of a run with its frozen
// inventory, the start behind a typed confirmation and an account
// step-up, the run itself over internal/ssh/remotecmd, the run history
// with its export as JSON and CSV, and the run interface the schedules
// build on.
//
// A step's command is interpreted by the login shell of the target
// account, with sudo by sh as root through "sudo -n". With Options.Detach
// it runs as a job on the host that outlives the SSH session and a restart
// of WebSSH (remotecmd.JobStart, ADR 0012); hosts without a job mechanism
// get the exec request of the Python release (remotecmd.Shell). The hosts
// of a run work in parallel up to Options.MaxParallelHosts; the host that
// runs WebSSH runs last and alone. Passwords come only from the
// saved passwords of internal/vault, bound to the target the user
// reviewed; host keys must already be trusted, nothing is accepted on
// first use.
package automation
