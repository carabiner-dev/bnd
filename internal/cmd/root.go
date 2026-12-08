// SPDX-FileCopyrightText: Copyright 2025 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"fmt"

	"github.com/carabiner-dev/command"
	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"sigs.k8s.io/release-utils/log"
	"sigs.k8s.io/release-utils/version"
)

const appname = "bnd"

var rootCmd = &cobra.Command{
	Short: fmt.Sprintf("%s: a utility to work with sigstore bundles", appname),
	Long: fmt.Sprintf(`
🥨 %s: a utility to work with attestations and sigstore bundles.
	
bnd (pronounced bind) is a utility that makes it easy to work with attestations
and sigstore bundles. It can create new bundles by "binding" a sattement, signing
it and wrappring it in a bundle. It can verify existing bundles, extract data
from them and inspect their contents.

`, appname),
	Use:               appname,
	SilenceUsage:      false,
	PersistentPreRunE: initLogging,
	Example: fmt.Sprintf(`
Create a new bundle by signing and bundling an attestation and its verification
material:

  %s statement --out=bundle.json statement.intoto.json

Inspect the resulting bundle:

  %s inspect bundle.json

Extract the in-toto attestation from the bundle:

  %s extract attestation bundle.json

Extract the predicate data from the bundle:

  %s extract predicate bundle.json

	`, appname, appname, appname, appname),
}

type commandLineOptions struct {
	logLevel string
}

var commandLineOpts = commandLineOptions{}

func initLogging(*cobra.Command, []string) error {
	return log.SetupGlobalLogger(commandLineOpts.logLevel)
}

// installHelp sets up the help of the root command and of every command
// under it to show the flags most runs need. A help that leaves flags
// out ends with a note that counts them by group, and --help-all shows
// them, all or those of one group. It goes after the commands are added.
func installHelp(root *cobra.Command) {
	command.InstallTieredHelp(root)
}

// Execute builds the command
func Execute() {
	rootCmd.PersistentFlags().StringVar(
		&commandLineOpts.logLevel,
		"log-level", "info", fmt.Sprintf("the logging verbosity, either %s", log.LevelNames()),
	)
	addStatement(rootCmd)
	addPredicate(rootCmd)
	addExtract(rootCmd)
	addInspect(rootCmd)
	addVerify(rootCmd)
	addPush(rootCmd)
	addPack(rootCmd)
	addUnpack(rootCmd)
	addCommit(rootCmd)
	addGet(rootCmd)
	addLs(rootCmd)
	rootCmd.AddCommand(version.WithFont("doom"))
	installHelp(rootCmd)

	if err := rootCmd.Execute(); err != nil {
		logrus.Fatal(err)
	}
}
