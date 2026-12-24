package main

import (
	"context"
	"os"

	"github.com/ylang-ylang/wander-cli/internal/cli"
)

func main() {
	app := cli.DefaultApp()
	os.Exit(app.Run(context.Background(), os.Args[1:]))
}
