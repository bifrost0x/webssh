package audit

import "strconv"

// KeyUpload is log_key_upload: a stored SSH key, by name.
func (l *Logger) KeyUpload(username, keyName string, ok bool, ip string) {
	l.write(Info, "KEY_UPLOAD_"+status(ok)+" | user="+sanitize(username)+" | key="+sanitize(keyName)+" | ip="+sanitize(ip))
}

// KeyRename is log_key_rename.
func (l *Logger) KeyRename(username, oldName, newName, ip string) {
	l.write(Info, "KEY_RENAME | user="+sanitize(username)+" | old="+sanitize(oldName)+" | new="+sanitize(newName)+" | ip="+sanitize(ip))
}

// KeyReplace is log_key_replace. A failed replacement names the key by
// its ID, as the Python release did.
func (l *Logger) KeyReplace(username, key string, ok bool, ip string) {
	l.write(Info, "KEY_REPLACE_"+status(ok)+" | user="+sanitize(username)+" | key="+sanitize(key)+" | ip="+sanitize(ip))
}

// KeyDelete is log_key_delete; the key is named by its ID.
func (l *Logger) KeyDelete(username, keyID, ip string) {
	l.write(Info, "KEY_DELETE | user="+sanitize(username)+" | key="+sanitize(keyID)+" | ip="+sanitize(ip))
}

// TailscaleSSH is log_tailscale_ssh_usage: one use of the node's shared
// Tailscale identity. errText is left out when empty.
func (l *Logger) TailscaleSSH(username, host string, port int, remoteUser, ip string, allowed bool, errText string) {
	state := "DENIED"
	if allowed {
		state = "AUTHORIZED"
	}
	msg := "TAILSCALE_SSH_" + state + " | user=" + sanitize(username) + " | target=" + sanitize(host) + ":" + strconv.Itoa(port) +
		" | remote_user=" + sanitize(remoteUser) + " | ip=" + sanitize(ip) + " | identity=shared-node"
	if errText != "" {
		msg += " | error=" + sanitize(errText)
	}
	l.write(Info, msg)
}
