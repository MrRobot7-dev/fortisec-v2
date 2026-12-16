// Package auth handles API key storage and retrieval.
// The API key is received once during registration and saved to the config file.
package auth

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// SaveAPIKey writes the API key into the agent.yaml config file.
// Called once after successful registration.
func SaveAPIKey(configPath, apiKey string) error {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("read config for key save: %w", err)
	}

	var raw map[string]interface{}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("parse config for key save: %w", err)
	}

	agent, ok := raw["agent"].(map[string]interface{})
	if !ok {
		agent = make(map[string]interface{})
		raw["agent"] = agent
	}
	agent["api_key"] = apiKey

	out, err := yaml.Marshal(raw)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	if err := os.WriteFile(configPath, out, 0600); err != nil {
		return fmt.Errorf("write config: %w", err)
	}

	return nil
}
