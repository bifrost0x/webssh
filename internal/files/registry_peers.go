package files

// PeerOpened notes a realtime connection of the user and its browser
// session (realtime OnOpen); PeerClosed forgets it again.
func (r *Registry) PeerOpened(userID int64, sessionID string, peerID uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.peers[userID] == nil {
		r.peers[userID] = map[uint64]string{}
	}
	r.peers[userID][peerID] = sessionID
}

// sessionOnline reports whether the browser session has an open realtime
// connection; r.mu is held.
func (r *Registry) sessionOnline(userID int64, sessionID string) bool {
	for _, s := range r.peers[userID] {
		if s == sessionID {
			return true
		}
	}
	return false
}

// PeerClosed forgets a connection; when it was the user's last one,
// the user's quick sources close (LastConnectionClosed).
func (r *Registry) PeerClosed(userID int64, peerID uint64) {
	r.mu.Lock()
	set := r.peers[userID]
	_, known := set[peerID]
	delete(set, peerID)
	last := known && len(set) == 0
	if len(set) == 0 {
		delete(r.peers, userID)
	}
	r.mu.Unlock()
	if last {
		r.LastConnectionClosed(userID)
	}
}

// LastConnectionClosed closes the Quick SFTP and SMB sources of the user,
// deferred while a transfer holds them; terminal session sources stay.
func (r *Registry) LastConnectionClosed(userID int64) {
	r.closeWhere(false, func(s *source) bool { return s.userID == userID && s.kind != SourceSFTPSession })
}

// RightsChanged closes the local sources of the user at once, held ones
// too: their grants can name a role the user just lost, and a source is
// checked against its grants only when it is opened. An open whose grant
// check ran before this call is refused when it registers.
func (r *Registry) RightsChanged(userID int64) {
	r.mu.Lock()
	r.rights[userID]++
	r.mu.Unlock()
	r.closeWhere(true, func(s *source) bool { return s.userID == userID && s.kind == SourceLocal })
}
