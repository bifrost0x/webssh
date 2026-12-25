package main

// areaExtensions are the areas of the build in a fixed order: one file
// wire_<area>.go each, so the areas never share lines of the composition
// root. An area joins the
// build as an extension; an area without hooks changes nothing.
var areaExtensions = []func() extension{
	passkeysArea,
	ldapArea,
	oidcArea,
	githubArea,
	accountsArea,
	gatewayArea,
	jobsArea,
	terminalArea,
	serveropsArea,
	discoveryArea,
	hostcontextArea,
	sharingArea,
	keysetupArea,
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
}

func init() {
	for _, area := range areaExtensions {
		register(area())
	}
}
