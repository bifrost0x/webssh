package principal

// Step-up action of the shared hosts.
const (
	// ActionHostShare shares a saved host with another account; the target
	// is "<host id>:<username>".
	ActionHostShare Action = "host.share"
)

var sharingActions = []Action{ActionHostShare}
