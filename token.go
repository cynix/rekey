package main

import (
	"crypto/sha1"
	"fmt"
	"strconv"
	"time"

	"gitlab.com/rucuriousyet/jwt"
)


type tokenCmd struct {
	Secret  string `short:"s" env:"SECRET" placeholder:"SECRET" help:"Signing secret. Prefer the ${env} environment variable or terminal prompt."`
	After   string `short:"a" placeholder:"TIME" help:"Start of token validity. Use RFC3339, @UNIX, or a signed offset in years (y), months (m), weeks (w), days (d), or hours (h)."`
	Expires string `short:"e" placeholder:"TIME" help:"End of token validity. Accepts the same formats as --after, or never."`
	UID     string `arg:"" help:"A unique user ID string."`
	Src     string `arg:"" help:"Source for which this token may submit keys."`
}

func (args *tokenCmd) Run() error {
	var nbf, exp int64

	if after := args.After; after != "" {
		if t, err := parseTimeSpec(after); err == nil {
			nbf = t.Unix()
		} else {
			return fmt.Errorf("invalid date/time '%s': %v", after, err)
		}
	}

	if expires := args.Expires; expires != "" {
		if expires == "never" {
			exp = int64(^uint64(0) >> 29) // pretty far in the future
		} else if t, err := parseTimeSpec(expires); err == nil {
			exp = t.Unix()
		} else {
			return fmt.Errorf("invalid date/time '%s': %v", expires, err)
		}
	}

	secret := args.Secret

	if secret == "" {
		s, err := SecureInput("Secret")
		if err != nil {
			return err
		}

		secret = s
	}

	token, err := generateToken([]byte(secret), args.UID, args.Src, nbf, exp)
	if err != nil {
		return err
	}

	fmt.Println(token)
	return nil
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

func generateToken(secret []byte, uid, src string, nbf, exp int64) (string, error) {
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
