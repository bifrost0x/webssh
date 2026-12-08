package commands

// reasons names the refusals people meet while they edit commands and
// sets, so that the page can show a translated text. The rules hand their
// messages around as text, the constants of params.go among them.
var reasons = map[string]string{
	msgDeclare:        "param_count",
	msgParamNames:     "param_names",
	msgArgvSteps:      "argument_steps_count",
	msgArgvOnly:       "argument_steps_only",
	msgArgvUndeclared: "argument_steps_undeclared",
	msgArgText:        "argument_text",
	msgFixedProgram:   "argument_program",
	msgUndeclared:     "argument_undeclared",
	msgWholeArgument:  "argument_whole",
	msgUnused:         "param_unused",
	msgTemplateLength: "argument_length",
	msgExactValues:    "param_values",
	msgValueText:      "param_value_text",
	msgInteractive:    "param_interactive",
	msgStartupLength:  "startup_length",
	msgSetName:        "set_name_required",
	msgSetNameLength:  "set_name_length",
	msgSetNameTaken:   "set_name_taken",
	msgSetEmpty:       "set_empty",
	msgSetStartup:     "set_startup_hosts",
	msgCommandFields:  "command_fields",
}
