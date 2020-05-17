package main

import (
	"crypto/sha1"
	"fmt"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/docopt/docopt-go"
	"gitlab.com/rucuriousyet/jwt"
	"golang.org/x/crypto/ssh/terminal"
)


func tokenCommand(args docopt.Opts) int {
	var nbf, exp int64

	if after, _ := args.String("--after"); len(after) > 0 {
		if t, err := parseTimeSpec(after); err == nil {
			nbf = t.Unix()
		} else {
			fmt.Fprintf(os.Stderr, "invalid date/time '%s': %v\n", after, err)
			return 1
		}
	}

	if expires, _ := args.String("--expires"); len(expires) > 0 {
		if expires == "never" {
			exp = int64(^uint64(0) >> 29) // pretty far in the future
		} else if t, err := parseTimeSpec(expires); err == nil {
			exp = t.Unix()
		} else {
			fmt.Fprintf(os.Stderr, "invalid date/time '%s': %v\n", expires, err)
			return 1
		}
	}

	secret, _ := args.String("--secret")

	if secret == "" {
		secret = os.Getenv("SECRET")
	}

	if secret == "" && terminal.IsTerminal(int(syscall.Stdin)) {
		fmt.Print("Secret: ")
		sec, err := terminal.ReadPassword(int(syscall.Stdin))
		fmt.Println()

		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to read secret: %v\n", err)
			return 1
		}

		secret = string(sec[:])
	}

	token, err := generate([]byte(secret), args["UID"].(string), args["SRC"].(string), nbf, exp)

	if err != nil {
		fmt.Fprintln(os.Stderr, "failed to generate token:", err)
		return 1
	}

	fmt.Println(token)
	return 0
}

func parseTimeSpec(spec string) (time.Time, error) {
	if spec == "" {
		return time.Time{}, fmt.Errorf("cannot parse an empty string")
	}

	if t, err := time.Parse(time.RFC3339, spec); err == nil {
		return t, nil
	}

	if spec[0] == '@' {
		if unix, err := strconv.ParseInt(spec[1:], 0, 64); err == nil {
			return time.Unix(unix, 0), nil
		} else {
			return time.Time{}, err
		}
	}

	var sign int

	switch spec[0] {
	case '+':
		sign = 1
	case '-':
		sign = -1
	default:
		return time.Time{}, fmt.Errorf("invalid time offset sign '%c' (must be + or -)", spec[0])
	}

	num, err := strconv.Atoi(spec[1:len(spec)-1])

	if err != nil {
		return time.Time{}, err
	}

	switch spec[len(spec)-1] {
	case 'y':
		return time.Now().AddDate(sign * num, 0, 0), nil
	case 'm':
		return time.Now().AddDate(0, sign * num, 0), nil
	case 'w':
		return time.Now().AddDate(0, 0, sign * num * 7), nil
	case 'd':
		return time.Now().AddDate(0, 0, sign * num), nil
	case 'h':
		return time.Now().Add(time.Duration(num) * time.Hour), nil
	default:
		return time.Time{}, fmt.Errorf("invalid time offset unit '%c' (must be y/m/w/d/h)", spec[len(spec)-1])
	}
}

func generate(secret []byte, uid, src string, nbf, exp int64) (string, error) {
	if len(secret) == 0 {
		return "", fmt.Errorf("no secret specified")
	}

	if len(uid) == 0 {
		return "", fmt.Errorf("no uid specified")
	}

	if len(src) == 0 {
		return "", fmt.Errorf("no src specified")
	}

	if nbf > 0 && exp > 0 && nbf > exp {
		return "", fmt.Errorf("token would expire before it becomes valid")
	}

	claims := map[string]interface{}{
		"v": 0,
		"iat": time.Now().UTC().Unix(),
	}

	if nbf > 0 {
		claims["nbf"] = nbf
	}

	if exp > 0 {
		claims["exp"] = exp
	}

	claims["d"] = map[string]string{
		"uid": uid,
		"src": fmt.Sprintf("%x", sha1.Sum([]byte(src))),
	}

	return jwt.New(jwt.HS256, secret, claims)
}
