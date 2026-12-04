package store

import (
	"SP_108_Red_ASM/internal/model"
	"database/sql"
	"time"

	"fmt"
	_ "modernc.org/sqlite"
)

func Open(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	err = schema(db)
	if err != nil {
		return nil, err
	}
	return db, nil
}

func schema(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS scan_cycle (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			started_at TIMESTAMP NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS assessment_import (
			cyc_id INTEGER PRIMARY KEY,
			FOREIGN KEY(cyc_id) REFERENCES scan_cycle(id)
		)`,
		`CREATE TABLE IF NOT EXISTS host (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			cyc_id INTEGER NOT NULL,
			ip TEXT NOT NULL,
			state TEXT NOT NULL,
			FOREIGN KEY(cyc_id) REFERENCES scan_cycle(id)
		)`,
		`CREATE TABLE IF NOT EXISTS port_service (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			host_id INTEGER NOT NULL,
			port INTEGER NOT NULL,
			proto TEXT NOT NULL,
			service TEXT NOT NULL,
			version TEXT,
			state TEXT NOT NULL,
			FOREIGN KEY(host_id) REFERENCES host(id)
		)`,
		`CREATE TABLE IF NOT EXISTS web_endpoint (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			host_id INTEGER NOT NULL,
			url TEXT NOT NULL,
			FOREIGN KEY(host_id) REFERENCES host(id)
		)`,
		`CREATE TABLE IF NOT EXISTS finding (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ep_id INTEGER NOT NULL,
			typ TEXT NOT NULL,
			det TEXT,
			raw TEXT,
			FOREIGN KEY(ep_id) REFERENCES web_endpoint(id)
		)`,
		`CREATE TABLE IF NOT EXISTS chg (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			cyc_id INTEGER NOT NULL,
			ent TEXT NOT NULL,
			key TEXT NOT NULL,
			typ TEXT NOT NULL,
			det TEXT,
			FOREIGN KEY(cyc_id) REFERENCES scan_cycle(id)
		)`,
	}
	for _, s := range stmts {
		_, err := db.Exec(s)
		if err != nil {
			return err
		}
	}
	return nil
}

func SaveCycle(db *sql.DB, hosts []model.Host, endpoints []model.ImportedEndpoint) (int64, error) {
	tx, err := db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	result, err := tx.Exec(
		`INSERT INTO scan_cycle (started_at) VALUES (?)`,
		time.Now().UTC(),
	)
	if err != nil {
		return 0, err
	}

	cycleID, err := result.LastInsertId()
	if err != nil {
		return 0, err
	}

	hostIDs := make(map[string]int64, len(hosts))
	for _, host := range hosts {
		hostID, err := saveHost(tx, cycleID, host)
		if err != nil {
			return 0, err
		}
		hostIDs[host.IP] = hostID

		for _, port := range host.Ports {
			if err := savePort(tx, hostID, port); err != nil {
				return 0, err
			}
		}
	}

	for _, endpoint := range endpoints {
		hostID, ok := hostIDs[endpoint.HostIP]
		if !ok {
			return 0, fmt.Errorf("imported endpoint host %q was not discovered in this cycle", endpoint.HostIP)
		}
		if endpoint.URL == "" {
			return 0, fmt.Errorf("imported endpoint for host %q has an empty URL", endpoint.HostIP)
		}

		result, err := tx.Exec(
			`INSERT INTO web_endpoint (host_id, url) VALUES (?, ?)`,
			hostID, endpoint.URL,
		)
		if err != nil {
			return 0, err
		}

		endpointID, err := result.LastInsertId()
		if err != nil {
			return 0, err
		}

		for _, finding := range endpoint.Findings {
			if finding.Typ == "" {
				return 0, fmt.Errorf("imported finding for %q has an empty type", endpoint.URL)
			}
			_, err := tx.Exec(
				`INSERT INTO finding (ep_id, typ, det, raw) VALUES (?, ?, ?, ?)`,
				endpointID, finding.Typ, finding.Det, finding.Raw,
			)
			if err != nil {
				return 0, err
			}
		}
	}
	if endpoints != nil {
		_, err := tx.Exec(
			`INSERT INTO assessment_import (cyc_id) VALUES (?)`,
			cycleID,
		)
		if err != nil {
			return 0, fmt.Errorf("record assessment import: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return cycleID, nil
}

func saveHost(tx *sql.Tx, cyc int64, h model.Host) (int64, error) {
	r, err := tx.Exec(
		`INSERT INTO host (cyc_id, ip, state) VALUES (?,?,?)`,
		cyc, h.IP, h.State,
	)
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

func savePort(tx *sql.Tx, hostID int64, p model.PortSvc) error {
	_, err := tx.Exec(
		`INSERT INTO port_service (host_id, port, proto, service, version, state) VALUES (?,?,?,?,?,?)`,
		hostID, p.Port, p.Proto, p.Service, p.Version, p.State,
	)
	return err
}
