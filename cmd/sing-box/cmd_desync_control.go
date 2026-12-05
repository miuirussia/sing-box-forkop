package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

func addDesyncControlCommands(root *cobra.Command) {
	for _, action := range []string{"state", "pin", "unpin", "forget", "unban", "relearn"} {
		var api, secret, outbound, network string
		use := action
		count := cobra.NoArgs
		switch action {
		case "pin":
			use += " host strategy-id"
			count = cobra.ExactArgs(2)
		case "unban":
			use += " host [strategy-id]"
			count = cobra.RangeArgs(1, 2)
		case "state":
		default:
			use += " host"
			count = cobra.ExactArgs(1)
		}
		command := &cobra.Command{Use: use, Short: "Inspect or control learning through Clash API", Args: count, RunE: func(cmd *cobra.Command, args []string) error {
			endpoint, err := url.Parse(api)
			if err != nil || endpoint.Host == "" || (endpoint.Scheme != "http" && endpoint.Scheme != "https") || endpoint.User != nil {
				return fmt.Errorf("api must be an HTTP(S) URL without credentials")
			}
			method := http.MethodPost
			var body io.Reader
			if action == "state" {
				method = http.MethodGet
				endpoint.Path = strings.TrimRight(endpoint.Path, "/") + "/desync"
				query := endpoint.Query()
				if outbound != "" {
					query.Set("outbound", outbound)
				}
				endpoint.RawQuery = query.Encode()
			} else {
				if outbound == "" {
					return fmt.Errorf("--outbound is required")
				}
				endpoint.Path = strings.TrimRight(endpoint.Path, "/") + "/desync/" + action
				value := map[string]string{"outbound": outbound, "host": args[0], "network": network}
				if len(args) > 1 {
					value["strategy"] = args[1]
				}
				data, _ := json.Marshal(value)
				body = bytes.NewReader(data)
			}
			request, err := http.NewRequestWithContext(cmd.Context(), method, endpoint.String(), body)
			if err != nil {
				return err
			}
			request.Header.Set("Content-Type", "application/json")
			if secret != "" {
				request.Header.Set("Authorization", "Bearer "+secret)
			}
			response, err := (&http.Client{Timeout: 15 * time.Second}).Do(request)
			if err != nil {
				return err
			}
			defer response.Body.Close()
			data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
			if err != nil {
				return err
			}
			if response.StatusCode != http.StatusOK {
				return fmt.Errorf("desync API HTTP %d: %s", response.StatusCode, data)
			}
			var result any
			if err = json.Unmarshal(data, &result); err != nil {
				return err
			}
			return writeDesyncJSON(cmd, result)
		}}
		command.Flags().StringVar(&api, "api", "http://127.0.0.1:9090", "Clash API URL")
		command.Flags().StringVar(&secret, "secret", "", "Clash API bearer token")
		command.Flags().StringVar(&outbound, "outbound", "", "desync outbound tag")
		command.Flags().StringVar(&network, "network", "tcp", "learning network: tcp or udp")
		root.AddCommand(command)
	}
}
