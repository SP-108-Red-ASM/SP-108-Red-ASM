package main

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"

	"SP_108_Red_ASM/internal/app"
	"SP_108_Red_ASM/internal/config"
	"SP_108_Red_ASM/internal/report"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return app.Run()
	}
	if len(args) == 1 && args[0] == "scope" {
		cfg, err := config.Cfg()
		if err != nil {
			return err
		}
		fmt.Printf("Configured scope (%d target(s))\n", len(cfg.Scope))
		for _, target := range cfg.Scope {
			fmt.Println(target)
		}
		return nil
	}
	if len(args) == 2 && args[0] == "import" {
		return app.ImportAssessment(args[1])
	}

	browse := len(args) == 1 && args[0] == "browse"
	var cycleID int64
	if !browse {
		if len(args) != 2 || args[0] != "report" {
			return fmt.Errorf("usage: cli [scope | report <cycle-id> | browse | import <file>]")
		}
		id, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil || id <= 0 {
			return fmt.Errorf("cycle ID must be a positive integer")
		}
		cycleID = id
	}

	cfg, err := config.Cfg()
	if err != nil {
		return err
	}
	path, err := filepath.Abs(cfg.DBPath)
	if err != nil {
		return err
	}
	dbURL := url.URL{
		Scheme:   "file",
		Path:     filepath.ToSlash(path),
		RawQuery: "mode=ro",
	}
	db, err := sql.Open("sqlite", dbURL.String())
	if err != nil {
		return err
	}
	defer db.Close()

	if browse {
		return report.ServeDashboard(db)
	}
	return report.SavedCycle(db, cycleID)
}
