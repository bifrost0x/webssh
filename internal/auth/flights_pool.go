package auth

import "container/list"

// flightPool indexes the flights of one pool: all of them by expiry, and
// per source in the order they arrived, with the sources grouped by how
// many flights they hold, so the largest source is found without a scan.
type flightPool struct {
	byExpiry list.List
	sources  map[string]*list.List
	// bySize[n] holds the sources with n flights; n never exceeds
	// maxFlightsPerSource.
	bySize [maxFlightsPerSource + 1]map[string]struct{}
}

func (p *flightPool) len() int { return p.byExpiry.Len() }

func (p *flightPool) count(source string) int {
	if l := p.sources[source]; l != nil {
		return l.Len()
	}
	return 0
}

// oldest returns the flight that expires first, or nil.
func (p *flightPool) oldest() *storedFlight {
	if e := p.byExpiry.Front(); e != nil {
		return e.Value.(*storedFlight)
	}
	return nil
}

// oldestOf returns the first flight of source still held, or nil.
func (p *flightPool) oldestOf(source string) *storedFlight {
	if l := p.sources[source]; l != nil {
		return l.Front().Value.(*storedFlight)
	}
	return nil
}

// toEvict returns the flight removed to make room in a full pool: the oldest of
// the source holding the most flights, or the oldest of the pool when no
// source holds more than one.
func (p *flightPool) toEvict() *storedFlight {
	for n := maxFlightsPerSource; n > 1; n-- {
		for src := range p.bySize[n] {
			return p.oldestOf(src)
		}
	}
	return p.oldest()
}

func (p *flightPool) resize(source string, from, to int) {
	if from > 0 {
		delete(p.bySize[from], source)
	}
	if to > 0 {
		if p.bySize[to] == nil {
			p.bySize[to] = map[string]struct{}{}
		}
		p.bySize[to][source] = struct{}{}
	}
}

func (p *flightPool) add(v *storedFlight) {
	// Flights mostly arrive in expiry order; the walk from the back
	// rarely moves.
	e := p.byExpiry.Back()
	for e != nil && v.expires.Before(e.Value.(*storedFlight).expires) {
		e = e.Prev()
	}
	if e == nil {
		v.inPool = p.byExpiry.PushFront(v)
	} else {
		v.inPool = p.byExpiry.InsertAfter(v, e)
	}
	if p.sources == nil {
		p.sources = map[string]*list.List{}
	}
	l := p.sources[v.source]
	if l == nil {
		l = list.New()
		p.sources[v.source] = l
	}
	v.inSource = l.PushBack(v)
	p.resize(v.source, l.Len()-1, l.Len())
}

func (p *flightPool) drop(v *storedFlight) {
	p.byExpiry.Remove(v.inPool)
	l := p.sources[v.source]
	if l == nil {
		return
	}
	l.Remove(v.inSource)
	p.resize(v.source, l.Len()+1, l.Len())
	if l.Len() == 0 {
		delete(p.sources, v.source)
	}
}
