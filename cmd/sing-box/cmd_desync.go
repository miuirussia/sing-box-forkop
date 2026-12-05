package main

import (
	"encoding/json"
	"fmt"
	"io"

	engine "github.com/sagernet/sing-box/common/desync"
	"github.com/sagernet/sing-box/option"
	desync "github.com/sagernet/sing-box/protocol/desync"
	"github.com/spf13/cobra"
)

func init() { mainCommand.AddCommand(newDesyncCommand()) }
func writeDesyncJSON(cmd *cobra.Command, value any) error {
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}
func readDesyncInput(cmd *cobra.Command, args []string) (string, error) {
	if len(args) > 0 {
		return args[0], nil
	}
	data, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 131073))
	if len(data) > 131072 {
		return "", fmt.Errorf("input exceeds 128 KiB")
	}
	return string(data), err
}
func decodeDesyncInput(input string) (option.DesyncOptions, error) {
	return option.DecodeDesyncStrategy(input)
}
func newDesyncCommand() *cobra.Command {
	root := &cobra.Command{Use: "desync", Short: "Validate, convert and probe Forkop desync strategies", SilenceUsage: true}
	root.AddCommand(&cobra.Command{Use: "capabilities", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		capabilities := desync.Capabilities()
		capabilities["protocols"] = desyncProbeProtocols()
		capabilities["limits"] = map[string]any{"max_bytes": 1048576, "timeout": "1s..15s", "attempts": 1, "adaptive_max_attempts": 8, "sweep_max_attempts": 5, "max_candidates": 32, "verify_bytes": "0..1048576", "ttl_range": "1..32"}
		capabilities["probe_modes"] = []string{"single", "adaptive", "sweep", "transfer", "ttl"}
		return writeDesyncJSON(cmd, capabilities)
	}})
	for _, verb := range []string{"import", "export", "check"} {
		root.AddCommand(&cobra.Command{Use: verb + " [strategy-or-json]", Args: cobra.MaximumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			input, err := readDesyncInput(cmd, args)
			if err != nil {
				return err
			}
			o, err := decodeDesyncInput(input)
			if err != nil {
				return err
			}
			if verb == "import" {
				return writeDesyncJSON(cmd, o)
			}
			o, err = option.NormalizeDesyncOptions(o)
			if err != nil {
				return err
			}
			if verb == "check" {
				if err = engine.Validate(o); err != nil {
					return err
				}
			}
			if verb == "export" {
				s, err := option.ExportDesyncStrategy(o)
				if err == nil {
					_, err = fmt.Fprintln(cmd.OutOrStdout(), s)
				}
				return err
			}
			return writeDesyncJSON(cmd, o)
		}})
	}
	root.AddCommand(newDesyncProbeCommand(), newDesyncTTLCommand())
	addDesyncControlCommands(root)
	root.AddCommand(&cobra.Command{
		Use: "describe", Short: "Describe preset defaults for strategy editors", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			presets, err := option.DesyncPresetDescriptions()
			if err != nil {
				return err
			}
			return writeDesyncJSON(cmd, map[string]any{"version": 2, "presets": presets})
		},
	})
	root.AddCommand(&cobra.Command{Use: "profiles [preset]", Short: "Inspect built-in programs", Args: cobra.MaximumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			descriptions, err := option.DesyncPresetDescriptions()
			if err != nil {
				return err
			}
			return writeDesyncJSON(cmd, descriptions)
		}
		off := false
		o, err := option.NormalizeDesyncOptions(option.DesyncOptions{Preset: args[0], AutoTune: &off})
		if err != nil {
			return err
		}
		return writeDesyncJSON(cmd, o.Profiles)
	}})
	return root
}
