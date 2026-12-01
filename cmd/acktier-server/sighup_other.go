//go:build windows

package main

import "context"

func watchSIGHUP(context.Context, func()) {}
