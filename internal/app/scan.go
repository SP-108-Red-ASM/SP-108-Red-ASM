package app

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"SP_108_Red_ASM/internal/config"
	"SP_108_Red_ASM/internal/diff"
	"SP_108_Red_ASM/internal/discovery"
	"SP_108_Red_ASM/internal/model"
	"SP_108_Red_ASM/internal/store"
)

const banner = `==================================================
  SP-108 :: Attack Surface Management
==================================================`

func Run() error {
	fmt.Println(banner)

	c, err := config.Cfg()
	if err != nil {
		return err
	}
	fmt.Printf("config loaded: %d target(s) in scope, %d worker(s)\n\n", len(c.Scope), c.Workers)

	var endpoints []model.ImportedEndpoint
	findingCount := 0
	importPath := os.Getenv("SP108_FINDINGS_FILE")
	if importPath != "" {
		data, err := os.ReadFile(importPath)
		if err != nil {
			return fmt.Errorf("read findings import: %w", err)
		}
		if err := json.Unmarshal(data, &endpoints); err != nil {
			return fmt.Errorf("decode findings import: %w", err)
		}
		if endpoints == nil {
			return fmt.Errorf("findings import must contain a JSON array")
		}
		for _, endpoint := range endpoints {
			findingCount += len(endpoint.Findings)
		}
	}

	db, err := store.Open(c.DBPath)
	if err != nil {
		return err
	}
	defer db.Close()

	hosts, err := discovery.Scan(c)
	if err != nil {
		return err
	}

	cyc, err := store.SaveCycle(db, hosts, endpoints)
	if err != nil {
		return err
	}

	changes, err := diff.Diff(db, cyc)
	if err != nil {
		return fmt.Errorf("compare saved cycle %d: %w", cyc, err)
	}

	summarize(hosts, cyc, c.DBPath, importPath != "", findingCount)
	fmt.Printf("Changes recorded:    %d\n", len(changes))
	for _, change := range changes {
		fmt.Printf("  %-14s %-5s %s", change.Typ, change.Ent, change.Key)
		if change.Det != "" {
			fmt.Printf("  %s", change.Det)
		}
		fmt.Println()
	}

	if os.Getenv("SP108_DEBUG") != "" {
		b, err := json.MarshalIndent(hosts, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println("\n--- raw host data (SP108_DEBUG) ---")
		fmt.Println(string(b))
	}

	return nil
}

func summarize(hosts []model.Host, cyc int64, dbPath string, imported bool, findings int) {
	up := 0
	ports := 0
	for _, h := range hosts {
		if h.State == "up" {
			up++
		}
		for _, p := range h.Ports {
			if p.State == "open" {
				ports++
			}
		}
	}

	fmt.Println()
	fmt.Println(strings.Repeat("=", 50))
	fmt.Println(" SCAN SUMMARY")
	fmt.Println(strings.Repeat("=", 50))
	fmt.Printf("Hosts up:            %d/%d\n", up, len(hosts))
	fmt.Printf("Open ports found:    %d\n", ports)
	if imported {
		fmt.Printf("Vuln findings:       %d (imported)\n", findings)
	} else {
		fmt.Println("Vuln findings:       no assessment imported")
	}
	fmt.Println()

	for _, h := range hosts {
		fmt.Printf("%s  [%s]\n", h.IP, h.State)
		for _, p := range h.Ports {
			svc := p.Service
			if svc == "" {
				svc = "unknown"
			}
			ver := p.Version
			if ver == "" {
				ver = "-"
			}
			fmt.Printf("  %-5d/%-4s %-7s %-12s %s\n", p.Port, p.Proto, p.State, svc, ver)
		}
		fmt.Println()
	}

	fmt.Printf("saved to database: %s (cycle #%d)\n", dbPath, cyc)
	fmt.Println(strings.Repeat("=", 50))
}
