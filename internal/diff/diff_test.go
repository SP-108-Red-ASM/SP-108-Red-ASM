package diff

import (
	"path/filepath"
	"testing"

	"SP_108_Red_ASM/internal/model"
	"SP_108_Red_ASM/internal/store"
)

func TestDiffPortState(t *testing.T) {
	tests := []struct {
		name     string
		previous string
		current  string
		want     int
	}{
		{"port opens", "closed", "open", 1},
		{"port closes", "open", "closed", 1},
		{"port stays open", "open", "open", 0},
		{"port disappears", "open", "", 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, err := store.Open(filepath.Join(t.TempDir(), "scan.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()

			save := func(state string) int64 {
				t.Helper()
				hosts := []model.Host{{
					IP:    "192.0.2.10",
					State: "up",
					Ports: []model.PortSvc{{
						Port:    8080,
						Proto:   "tcp",
						Service: "http",
						State:   state,
					}},
				}}
				if state == "" {
					hosts[0].Ports = nil
				}
				cycleID, err := store.SaveCycle(db, hosts, nil)
				if err != nil {
					t.Fatal(err)
				}
				return cycleID
			}

			save(tt.previous)
			cycleID := save(tt.current)

			changes, err := Diff(db, cycleID)
			if err != nil {
				t.Fatal(err)
			}
			if len(changes) != tt.want {
				t.Fatalf("got %d changes, want %d: %+v", len(changes), tt.want, changes)
			}
			if tt.want == 1 {
				change := changes[0]
				wantDetail := tt.previous + " -> " + tt.current
				wantType := "state_changed"
				if tt.current == "" {
					wantType = "gone"
					wantDetail = "http"
				}
				if change.Typ != wantType || change.Key != "192.0.2.10:8080/tcp" || change.Det != wantDetail {
					t.Fatalf("unexpected change: %+v", change)
				}
			}

			var saved int
			err = db.QueryRow(`SELECT COUNT(*) FROM chg WHERE cyc_id = ?`, cycleID).Scan(&saved)
			if err != nil {
				t.Fatal(err)
			}
			if saved != tt.want {
				t.Fatalf("saved %d changes for cycle %d, want %d", saved, cycleID, tt.want)
			}
		})
	}
}
