package app

import (
	"encoding/json"
	"fmt"
	"os"

	"SP_108_Red_ASM/internal/config"
	"SP_108_Red_ASM/internal/diff"
	"SP_108_Red_ASM/internal/model"
	"SP_108_Red_ASM/internal/store"
)

func ImportAssessment(path string) error {
	cfg, err := config.Cfg()
	if err != nil {
		return err
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read assessment export: %w", err)
	}

	var endpoints []model.ImportedEndpoint
	if err := json.Unmarshal(data, &endpoints); err != nil {
		return fmt.Errorf("decode assessment export: %w", err)
	}
	if endpoints == nil {
		return fmt.Errorf("assessment export must contain a JSON array")
	}

	seen := make(map[string]bool)
	var hosts []model.Host
	for _, endpoint := range endpoints {
		if !config.Allowed(endpoint.HostIP, cfg.Scope) {
			return fmt.Errorf("imported host %q is outside the configured scope", endpoint.HostIP)
		}
		if seen[endpoint.HostIP] {
			continue
		}
		seen[endpoint.HostIP] = true
		hosts = append(hosts, model.Host{IP: endpoint.HostIP, State: "imported"})
	}

	db, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer db.Close()

	cycleID, err := store.SaveCycle(db, hosts, endpoints)
	if err != nil {
		return fmt.Errorf("save assessment cycle: %w", err)
	}

	changes, err := diff.CompareImportedFindings(db, cycleID)
	if err != nil {
		return fmt.Errorf("assessment cycle %d was saved but change comparison failed: %w", cycleID, err)
	}

	fmt.Printf("Saved assessment cycle %d with %d change(s)\n", cycleID, len(changes))
	return nil
}
