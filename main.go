package main

import (
	"fmt"
	"os"

	"github.com/docopt/docopt-go"
)


var Version string


func main() {
	usage := `
Usage:
  rekey token [--secret=SECRET] [--after=TIME] [--expires=TIME] UID SRC
  rekey geli [--config=FILE] [--base=URL] [--token=TOKEN] [--index=N] [PROVIDER...]
  rekey root [--config=FILE] [--base=URL] [--token=TOKEN]
  rekey post [--config=FILE] [--base=URL] [--token=TOKEN]
  rekey view [--base=URL] [--key=KEY] [--count=N] SRC TYPE
  rekey --help
  rekey --version

Commands:
  token                Generate a token to use with the service.
  geli                 Rekey GELI providers.
  root                 Rekey root password.
  view                 View stored passwords.

Global Options:
  -h, --help           Display this help message and exit.
  --version            Display version and exit.

Comamnd Options:
  Not all options are applicable to every command.

  -s, --secret=SECRET  The secret used for signing the token. Can also be
                       specified via the environment variable 'SECRET' or
                       entered when prompted.
  -a, --after=TIME     Start of token validity.
  -e, --expires=TIME   End of token validity.
  UID                  A unique user ID string.
  SRC                  Source for which this token may submit keys.

  --config=FILE        Configuration file containing API endpoint, token,
                       GELI providers, etc. If not specified, the default
                       location will be searched.
  --base=URL           API base endpoint to use instead of the default.
  --token=TOKEN        Token for submitting the new key.
  -i, --index=N        GELI key index to rekey.
  PROVIDER             Glob patterns of GELI providers to rekey. Relative
                       paths are assumed to be under /dev.

  -k, --key=KEY        Base64-encoded private key to decrypt stored keys.
                       Can also be specified via the environment variable
                       'KEY' or entered when prompted.
  -n, --count=N        Maximum number of keys to display.
  SRC                  Name of the source to view.
  TYPE                 'geli' or 'root'.

Date/Time:
  Date/time for the --expires option can be specified in several ways:

  * RFC3339 string: 2006-01-02T15:04:05-07:00
  * Offset from now: +<num><unit> where <num> is an integer and <unit> is
    y (year), m (month), w (week), d (day), or h (hour).
  * Unix epoch time: @1136239445

Security:
  Supplying secrets with --secret or --key is insecure. Instead, they can
  be entered in the terminal when prompted, or given in the corresponding
  environment variables listed in the descriptions above.
`

	args, err := docopt.ParseArgs(usage, os.Args[1:], Version)

	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	if args["token"].(bool) {
		err = tokenCommand(args)
	} else if args["view"].(bool) {
		err = viewCommand(args)
	} else {
		err = func() error {
			config, err := LoadConfig(args)

			if err != nil {
				return err
			}

			if args["geli"].(bool) {
				return geliCommand(config)
			} else if args["root"].(bool) {
				return rootCommand(config)
			} else if args["post"].(bool) {
				return postCommand(config)
			}

			return fmt.Errorf("invalid command")
		}()
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
