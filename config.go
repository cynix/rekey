package main

import (
	"net/url"
)


type Config struct {
	Base url.URL
	Token string
	Index int
	Providers []string
}
