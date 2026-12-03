// Package jobs runs the periodic background jobs of the process: one
// owner and at most one run at a time per job, a run at most once per
// claim across restarts, and a bounded shutdown. Capabilities expose job
// functions; cmd/webssh registers them.
package jobs
