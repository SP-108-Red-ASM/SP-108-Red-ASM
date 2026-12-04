package store

import (
	"path/filepath"
	"testing"

	"SP_108_Red_ASM/internal/model"
)

func TestSaveCycleLinksImportedFinding(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "scan.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	const hostIP = "192.0.2.10"
	const endpointURL = "http://192.0.2.10:8080/sample"
	const findingType = "fixture-finding"

	hosts := []model.Host{
		{
			IP:    hostIP,
			State: "up",
			Ports: []model.PortSvc{
				{Port: 8080, Proto: "tcp", State: "open", Service: "http"},
			},
		},
	}
	endpoints := []model.ImportedEndpoint{
		{
			HostIP: hostIP,
			URL:    endpointURL,
			Findings: []model.Finding{
				{Typ: findingType, Det: "Synthetic assessment result"},
			},
		},
	}

	cycleID, err := SaveCycle(db, hosts, endpoints)
	if err != nil {
		t.Fatal(err)
	}

	var gotIP, gotURL, gotType string
	err = db.QueryRow(`
		SELECT h.ip, e.url, f.typ
		FROM finding f
		JOIN web_endpoint e ON e.id = f.ep_id
		JOIN host h ON h.id = e.host_id
		WHERE h.cyc_id = ?
	`, cycleID).Scan(&gotIP, &gotURL, &gotType)
	if err != nil {
		t.Fatalf("query finding for cycle %d: %v", cycleID, err)
	}

	if gotIP != hostIP || gotURL != endpointURL || gotType != findingType {
		t.Fatalf("unexpected finding for cycle %d: host=%q endpoint=%q type=%q",
			cycleID, gotIP, gotURL, gotType)
	}
}
