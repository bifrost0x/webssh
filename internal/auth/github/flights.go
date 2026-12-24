package github

import "errors"

// errState is every refused callback state (GitHubStateError): missing,
// expired, replayed, from another browser or another configuration.
var errState = errors.New("github: OAuth state is unavailable")
