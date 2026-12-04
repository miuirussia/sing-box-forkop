package main

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/sagernet/sing-box/option"
)

func TestDesyncCLIProfiles(t *testing.T) {
	for _, name := range append([]string{""}, option.DesyncPresets...) {
		t.Run(name, func(t *testing.T) {
			cmd := newDesyncCommand()
			var out bytes.Buffer
			cmd.SetOut(&out)
			args := []string{"profiles"}
			if name != "" {
				args = append(args, name)
			}
			cmd.SetArgs(args)
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			if name == "" {
				var descriptions []option.DesyncPresetDescription
				if err := json.Unmarshal(out.Bytes(), &descriptions); err != nil || len(descriptions) != len(option.DesyncPresets) {
					t.Fatal("incomplete presets")
				}
			} else {
				var profiles []option.DesyncProfile
				if err := json.Unmarshal(out.Bytes(), &profiles); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	for _, name := range []string{"1", "zapret-21", "unknown"} {
		cmd := newDesyncCommand()
		cmd.SetArgs([]string{"profiles", name})
		if err := cmd.Execute(); err == nil {
			t.Fatal("invalid preset accepted")
		}
	}
}

func TestDesyncCLIDescription(t *testing.T) {
	cmd := newDesyncCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"describe"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	var description struct {
		Version int                              `json:"version"`
		Presets []option.DesyncPresetDescription `json:"presets"`
	}
	if err := json.Unmarshal(out.Bytes(), &description); err != nil {
		t.Fatal(err)
	}
	if description.Version != 2 || len(description.Presets) != len(option.DesyncPresets) {
		t.Fatal("editor description does not cover the advertised presets")
	}
}
