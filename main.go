package main

import "github.com/alecthomas/kong"

var Version string

func main() {
	var cli struct {
		Version kong.VersionFlag `help:"Display version and exit."`
		Config  string           `placeholder:"FILE" help:"Configuration file. Searches the default location if omitted."`
		Token   tokenCmd         `cmd:"" help:"Generate a token to use with the service."`
		Geli    geliCmd          `cmd:"" help:"Rekey GELI providers."`
		Root    rootCmd          `cmd:"" help:"Rekey the root password."`
		Post    postCmd          `cmd:"" help:"Generate and post a password."`
		View    viewCmd          `cmd:"" help:"View stored passwords."`
	}

	ctx := kong.Parse(&cli,
		kong.Name("rekey"),
		kong.Vars{"version": Version},
	)
	ctx.FatalIfErrorf(ctx.Run(cli.Config))
}
