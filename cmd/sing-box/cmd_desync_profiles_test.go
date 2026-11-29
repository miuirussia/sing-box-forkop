package main

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/sagernet/sing-box/option"
)

func TestDesyncCLIProfiles(t *testing.T) {
	for _, number := range []string{"", "1", "21", "484"} {
		t.Run(number, func(t *testing.T) {
			cmd := newDesyncCommand()
			var out bytes.Buffer
			cmd.SetOut(&out)
			args := []string{"profiles"}
			if number != "" {
				args = append(args, number)
			}
			cmd.SetArgs(args)
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			if number == "" {
				var profiles []option.DesyncProfile
				if err := json.Unmarshal(out.Bytes(), &profiles); err != nil || len(profiles) != 484 || profiles[0].Number != 1 || profiles[483].Number != 484 {
					t.Fatalf("incomplete catalogue: %v", err)
				}
			} else {
				var profile option.DesyncProfile
				if err := json.Unmarshal(out.Bytes(), &profile); err != nil || profile.Preset != "zapret-"+number || len(profile.Chain) == 0 {
					t.Fatalf("wrong profile: %+v, %v", profile, err)
				}
				var public map[string]any
				if err := json.Unmarshal(out.Bytes(), &public); err != nil || public["number"] == nil || public["chain"] == nil {
					t.Fatal("profile fields must use the public JSON names")
				}
			}
		})
	}
	for _, number := range []string{"0", "485", "-1", "1.5", "unknown"} {
		cmd := newDesyncCommand()
		cmd.SetArgs([]string{"profiles", number})
		if err := cmd.Execute(); err == nil {
			t.Fatalf("invalid profile %q accepted", number)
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
	if description.Version != 1 || len(description.Presets) != len(option.DesyncPresets) {
		t.Fatal("editor description does not cover the advertised presets")
	}
}
