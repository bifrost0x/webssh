package servicemap

import "context"

// Limits of one evaluation. The files come from the server, which may be
// hostile: a few lines can include each other into millions.
const (
	maxWork     = 8_000_000
	maxIncludes = 2000
	// Nginx Proxy Manager writes eight or more for every host.
	maxNginxIncludes = 12000
	maxContainers    = 200
	maxListeners     = 4000
	maxPrograms      = 200
	maxServices      = 2000
	// A service with this many programs may have more that were not kept.
	maxServicePrograms = 3
	maxWebPrograms     = 200
	maxSockets         = 1000 // lines about socket files and their services
	maxLinks           = 5000
	maxListen          = 64
	maxVars            = 200
	maxVarText         = 4096
	// The program lists at most 400 names of each kind in one directory.
	maxNames = 500
)

// budget is the work one evaluation may do, shared by all its readers.
type budget struct {
	ctx  context.Context
	left int
	tick int
}

func newBudget(ctx context.Context) *budget { return &budget{ctx: ctx, left: maxWork} }

// over reports that the work is used up or the caller has gone.
func (b *budget) over() bool { return b.left <= 0 }

// spend takes n units, about one step each. false means that the reader
// stops where it is and names the gap.
func (b *budget) spend(n int) bool {
	if n > b.left {
		b.left = 0
		return false
	}
	b.left -= n
	if b.tick += n; b.tick >= 1<<14 {
		b.tick = 0
		if b.ctx.Err() != nil {
			b.left = 0
		}
	}
	return b.left > 0
}
