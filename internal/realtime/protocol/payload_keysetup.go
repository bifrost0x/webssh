package protocol

import "errors"

// Payloads of hosts.key_setup.* (internal/keysetup): a saved host moves
// from password to key sign-in.

// Message types of the area "keysetup".
const (
	TypeKeySetupRun    = "hosts.key_setup.run"
	TypeKeySetupCancel = "hosts.key_setup.cancel"
	TypeKeySetupStep   = "hosts.key_setup.step"
)

// KeySetupRun starts the change. The passwords are those of terminal.open:
// typed for this attempt or, with the saved flag, the assigned one.
type KeySetupRun struct {
	// RequestID correlates the steps and the prompts of the connection.
	RequestID string `json:"request_id"`
	ProfileID string `json:"profile_id"`
	// KeyID is a stored key to use; without it a new key is created, which
	// needs a step-up grant for key.upload.
	KeyID  string `json:"key_id,omitzero"`
	StepUp string `json:"step_up,omitzero"`
	// Installed says the user added the public key to the host by hand: it
	// is only checked. It needs KeyID.
	Installed bool `json:"installed,omitzero"`

	Password           string `json:"password,omitzero"`
	SavedPassword      bool   `json:"saved_password,omitzero"`
	JumpPassword       string `json:"jump_password,omitzero"`
	JumpSavedPassword  bool   `json:"jump_saved_password,omitzero"`
	SOCKSPassword      string `json:"socks_password,omitzero"`
	SOCKSSavedPassword bool   `json:"socks_saved_password,omitzero"`
}

// Validate implements Validator.
func (r *KeySetupRun) Validate() error {
	switch {
	case !validToken(r.RequestID, MaxIDLen, false):
		return errors.New("request_id is invalid")
	case r.ProfileID == "":
		return errors.New("profile_id is missing")
	case r.Installed && r.KeyID == "":
		return errors.New("key_id is missing")
	}
	return nil
}

// KeySetupCancel ends a running change of this connection.
type KeySetupCancel struct {
	RequestID string `json:"request_id"`
}

// KeySetupStep tells the page which step begins: connect, key, install,
// verify or save.
type KeySetupStep struct {
	RequestID string `json:"request_id"`
	Step      string `json:"step"`
}

// Outcomes of KeySetupDone.
const (
	KeySetupSwitched = "switched"
	KeySetupManual   = "manual"
)

// KeySetupDone is the result of hosts.key_setup.run. With "manual" WebSSH
// could not write the key on the host: the user adds AuthorizedKey there
// and sends the request again with KeyID and Installed.
type KeySetupDone struct {
	Outcome       string `json:"outcome"`
	KeyID         string `json:"key_id"`
	KeyName       string `json:"key_name"`
	AuthorizedKey string `json:"authorized_key"`
	// UnusedCredentialID is the saved password the host used, when nothing
	// else uses it now.
	UnusedCredentialID string `json:"unused_credential_id,omitzero"`
}
