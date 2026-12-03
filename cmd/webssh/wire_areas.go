package main

// areaExtensions are the areas of the build in a fixed order: one file
// wire_<area>.go each, so the areas never share lines of the composition
// root. An area joins the
// build as an extension; an area without hooks changes nothing.
var areaExtensions = []func() extension{
	ldapArea,
	oidcArea,
	githubArea,
	accountsArea,
	sshextArea,
	gatewayArea,
	jobsArea,
	terminalArea,
	serveropsArea,
	discoveryArea,
	hostcontextArea,
	filesArea,
	sftpArea,
	smbArea,
	localArea,
	credentialsArea,
	transfersArea,
	commandsArea,
	automationArea,
	schedulesArea,
	backupArea,
	rotationArea,
	operationsArea,
	platformArea,
}

func init() {
	for _, area := range areaExtensions {
		register(area())
	}
}
