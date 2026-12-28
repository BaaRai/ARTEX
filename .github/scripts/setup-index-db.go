// Build the CI database for online index checks using the same migration
// order, history and transactions as a new installation.
package main

import (
	"log"
	"os"

	"github.com/Autumn-27/artex/db"
)

func main() {
	dsn := os.Getenv("SQL_DSN")
	if dsn == "" {
		log.Fatal("SQL_DSN is required")
	}
	d, err := db.Open(dsn)
	if err != nil {
		log.Fatal(err)
	}
	d.Close()
}
