// Command garm-provider-tart is a GARM external provider that runs ephemeral
// macOS runners as Tart VMs on a dedicated Mac reached over SSH. It follows
// the external provider contract: environment in, JSON on stdin/stdout.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/cloudbase/garm-provider-common/execution"
	commonExecution "github.com/cloudbase/garm-provider-common/execution/common"

	"github.com/cloud-pool-managers/garm-provider-tart/provider"
)

var osExit = os.Exit

// loadProvider builds the provider from its config file (replaceable in tests).
var loadProvider = func(path, controllerID string) (any, error) {
	return provider.NewFromFile(path, controllerID)
}

func main() { osExit(run()) }

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	env, err := execution.GetEnvironment()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	prov, err := loadProvider(env.ProviderConfigFile, env.ControllerID)
	if err != nil {
		fmt.Fprintln(os.Stderr, "loading provider config:", err)
		return 1
	}
	result, err := env.Run(ctx, prov)
	if err != nil {
		fmt.Fprint(os.Stderr, err.Error())
		return commonExecution.ResolveErrorToExitCode(err)
	}
	if len(result) > 0 {
		fmt.Fprint(os.Stdout, result)
	}
	return 0
}
