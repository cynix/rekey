package main

import (
	"fmt"
)

func postCommand(config Config) error {
	p, err := NewPassword("p", config)
	if err != nil {
		return err
	}

	fmt.Println(p.password)
	return nil
}
