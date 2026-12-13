package main

import (
	"crypto/sha1"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"gitlab.com/rucuriousyet/jwt"
)

func TestParseTimeSpec(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		for _, tt := range []struct {
			spec string
			want time.Time
		}{
			{"2024-05-04T12:13:14+02:00", time.Date(2024, 5, 4, 10, 13, 14, 0, time.UTC)},
			{"@1700000000", time.Unix(1700000000, 0)},
			{"+2h", now.Add(2 * time.Hour)},
			{"-2d", now.AddDate(0, 0, -2)},
			{"+2w", now.AddDate(0, 0, 14)},
			{"-1m", now.AddDate(0, -1, 0)},
			{"+1y", now.AddDate(1, 0, 0)},
		} {
			got, err := parseTimeSpec(tt.spec)
			if err != nil || !got.Equal(tt.want) {
				t.Errorf("parseTimeSpec(%q) = %v, %v, want %v", tt.spec, got, err, tt.want)
			}
		}
	})

	for _, spec := range []string{"", "@invalid", "2d", "+xd", "+2s"} {
		if _, err := parseTimeSpec(spec); err == nil {
			t.Errorf("parseTimeSpec(%q) accepted an invalid time", spec)
		}
	}
}

func TestGenerateToken(t *testing.T) {
	for _, tt := range []struct {
		name     string
		nbf, exp int64
	}{
		{"without validity window", 0, 0},
		{"with validity window", 1700000000, 1700003600},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				secret := []byte("test-secret")

				raw, err := generateToken(secret, "test-user", "test-source", tt.nbf, tt.exp)
				if err != nil {
					t.Fatal(err)
				}

				if strings.Count(raw, ".") != 2 {
					t.Fatal("expected a three-part JWT")
				}

				token, err := jwt.Parse(raw)
				if err != nil {
					t.Fatal(err)
				}

				if token.SigningAlgorithm != jwt.HS256 || !token.VerifySignature(secret) {
					t.Error("expected a valid HS256 signature")
				}

				want := jwt.M{
					"v":   float64(0),
					"iat": float64(time.Now().Unix()),
					"d":   map[string]any{"uid": "test-user", "src": fmt.Sprintf("%x", sha1.Sum([]byte("test-source")))},
				}
				if tt.nbf > 0 {
					want["nbf"] = float64(tt.nbf)
					want["exp"] = float64(tt.exp)
				}

				if !reflect.DeepEqual(token.Claims, want) {
					t.Errorf("claims = %v, want %v", token.Claims, want)
				}
			})
		})
	}
}

func TestGenerateTokenRejectsInvalidInput(t *testing.T) {
	for _, tt := range []struct {
		name, secret, uid, src string
		nbf, exp               int64
		wantError              string
	}{
		{"missing secret", "", "user", "source", 0, 0, "no secret specified"},
		{"missing UID", "secret", "", "source", 0, 0, "no uid specified"},
		{"missing source", "secret", "user", "", 0, 0, "no src specified"},
		{"expiry before start", "secret", "user", "source", 2, 1, "expire before it becomes valid"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := generateToken([]byte(tt.secret), tt.uid, tt.src, tt.nbf, tt.exp)
			if err == nil || !strings.Contains(err.Error(), tt.wantError) {
				t.Errorf("generateToken error = %v, want %q", err, tt.wantError)
			}
		})
	}
}
