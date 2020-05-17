package main

import (
	"fmt"
	"io/ioutil"
	"os"

	"github.com/docopt/docopt-go"
	"gopkg.in/yaml.v2"
)


const (
	defaultConfig = "/usr/local/etc/rekey.yaml"
)


func main() {
	usage := fmt.Sprintf(`
Usage:
  rekey token [--secret=SECRET] [--after=TIME] [--expires=TIME] UID SRC
  rekey geli [--config=FILE] [--base=URL] [--token=TOKEN] [--index=N] [PROVIDER...]
  rekey root [--config=FILE] [--base=URL] [--token=TOKEN]
  rekey --help
  rekey --version

Commands:
  token                Generate a token to use with the service.
  geli                 Rekey GELI providers.
  root                 Rekey root password.

Global Options:
  -h, --help           Display this help message and exit.
  --version            Display version and exit.

token Comamnd Options:
  -s, --secret=SECRET  The secret used for signing the token. Can also be
                       specified via the environment variable 'SECRET' or
                       entered when prompted.
  -a, --after=TIME     Start of token validity.
  -e, --expires=TIME   End of token validity.
  UID                  A unique user ID string.
  SRC                  Source for which this token may submit keys.

geli/root Command Options:
  --config=FILE        Configuration file containing API endpoint, token,
                       GELI providers, etc. If not specified, will try to
                       load %s if it exists.
  --base=URL           API base endpoint to use instead of the default.
  --token=TOKEN        Token for submitting the new key.
  -i, --index=N        GELI key index to rekey.
  PROVIDER             Glob patterns of GELI providers to rekey. Relative
                       paths are assumed to be under /dev.

Date/Time:
  Date/time for the --expires option can be specified in several ways:

  * RFC3339 string: 2006-01-02T15:04:05-07:00
  * Offset from now: +<num><unit> where <num> is an integer and <unit> is
    y (year), m (month), w (week), d (day), or h (hour).
  * Unix epoch time: @1136239445

Secret:
  Supplying the secret with --secret is not secure. Instead, it should be
  entered when prompted, or given in the environment variable 'SECRET'.
`, defaultConfig)

	args, err := docopt.ParseArgs(usage, os.Args[1:], "1.0.0")

	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	var config Config

	cfg, _ := args.String("--config")

	if len(cfg) == 0 && exists(defaultConfig) {
		cfg = defaultConfig
	}

	if len(cfg) > 0 {
		y, err := ioutil.ReadFile(cfg)

		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to load '%s': %v", cfg, err)
			os.Exit(1)
		}

		if err := yaml.Unmarshal(y, &config); err != nil {
			fmt.Fprintf(os.Stderr, "failed to load '%s': %v", cfg, err)
		}
	}

	if args["token"].(bool) {
		os.Exit(tokenCommand(args))
	} else if args["geli"].(bool) {
		os.Exit(geliCommand(args, config))
	} else if args["root"].(bool) {
		os.Exit(rootCommand(args, config))
	}
}

func exists(filename string) bool {
	s, err := os.Stat(filename)
	return err == nil && !s.IsDir()
}
