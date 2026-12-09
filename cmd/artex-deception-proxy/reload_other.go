//go:build !unix

package main

import "os"

func notifyReload(_ chan<- os.Signal) {}
