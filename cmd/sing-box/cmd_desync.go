package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"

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
		capabilities["limits"] = map[string]any{"max_bytes": 1048576, "timeout": "1s..15s", "attempts": 1, "adaptive_max_attempts": 8, "sweep_max_attempts": 5, "max_candidates": 32}
		capabilities["probe_modes"] = []string{"single", "adaptive", "sweep"}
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
	root.AddCommand(newDesyncProbeCommand())
	root.AddCommand(&cobra.Command{
		Use: "describe", Short: "Describe preset defaults for strategy editors", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			presets, err := option.DesyncPresetDescriptions()
			if err != nil {
				return err
			}
			return writeDesyncJSON(cmd, map[string]any{"version": 1, "presets": presets})
		},
	})
	root.AddCommand(&cobra.Command{Use: "profiles [number]", Short: "List or inspect Zapret Golden/Silver profiles", Args: cobra.MaximumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		profiles := option.DesyncZapretProfiles()
		if len(args) == 0 {
			return writeDesyncJSON(cmd, profiles)
		}
		number, err := strconv.Atoi(args[0])
		if err != nil || number < 1 || number > len(profiles) {
			return fmt.Errorf("profile number must be 1..%d", len(profiles))
		}
		return writeDesyncJSON(cmd, profiles[number-1])
	}})
	return root
}
