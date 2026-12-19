package main

import "github.com/alecthomas/kong"

var Version string

type cliOptions struct {
	Version kong.VersionFlag `help:"Display version and exit."`
	Config  string           `placeholder:"FILE" help:"Configuration file. Uses the default location if omitted."`
	Enroll  enrollCmd        `cmd:"" help:"Enroll a host or viewer, replacing any existing storage credentials."`
	Revoke  revokeCmd        `cmd:"" help:"Revoke storage credentials for a host or viewer."`
	List    listCmd          `cmd:"" help:"List provisioned hosts and viewers."`
	Geli    geliCmd          `cmd:"" help:"Rekey GELI providers."`
	Root    rootCmd          `cmd:"" help:"Rekey the root password."`
	Post    postCmd          `cmd:"" help:"Generate and post a password."`
	View    viewCmd          `cmd:"" help:"View stored passwords."`
}

func main() {
	var cli cliOptions

	ctx := kong.Parse(&cli,
		kong.Name("rekey"),
		kong.Vars{"version": Version},
	)
	ctx.FatalIfErrorf(ctx.Run(cli.Config))
}
