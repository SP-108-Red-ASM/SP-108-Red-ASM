package diff

import (
	"SP_108_Red_ASM/internal/model"
	"database/sql"
	"fmt"
)

func Diff(db *sql.DB, cyc int64) ([]model.Change, error) {
	prev, err := prevCycle(db, cyc)
	if err != nil {
		return nil, err
	}
	if prev == 0 {
		return nil, nil
	}

	var chgs []model.Change

	rows, err := db.Query(`
		SELECT ip FROM host WHERE cyc_id = ? AND ip NOT IN (SELECT ip FROM host WHERE cyc_id = ?)
	`, cyc, prev)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var ip string
		err = rows.Scan(&ip)
		if err != nil {
			rows.Close()
			return nil, err
		}
		chgs = append(chgs, model.Change{Cyc: cyc, Ent: "host", Key: ip, Typ: "new"})
	}
	rows.Close()

	rows, err = db.Query(`
		SELECT ip FROM host WHERE cyc_id = ? AND ip NOT IN (SELECT ip FROM host WHERE cyc_id = ?)
	`, prev, cyc)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var ip string
		err = rows.Scan(&ip)
		if err != nil {
			rows.Close()
			return nil, err
		}
		chgs = append(chgs, model.Change{Cyc: cyc, Ent: "host", Key: ip, Typ: "gone"})
	}
	rows.Close()

	rows, err = db.Query(`
		SELECT h.ip, p.port, p.service FROM port_service p
		JOIN host h ON h.id = p.host_id
		WHERE h.cyc_id = ?
		AND (h.ip, p.port) NOT IN (
			SELECT h2.ip, p2.port FROM port_service p2 JOIN host h2 ON h2.id = p2.host_id WHERE h2.cyc_id = ?
		)
	`, cyc, prev)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var ip, svc string
		var port int
		err = rows.Scan(&ip, &port, &svc)
		if err != nil {
			rows.Close()
			return nil, err
		}
		chgs = append(chgs, model.Change{Cyc: cyc, Ent: "port", Key: fmt.Sprintf("%s:%d", ip, port), Typ: "new", Det: svc})
	}
	rows.Close()

	rows, err = db.Query(`
		SELECT h.ip, p.port, p.proto, old_p.state, p.state
		FROM port_service p
		JOIN host h ON h.id = p.host_id
		JOIN host old_h ON old_h.ip = h.ip AND old_h.cyc_id = ?
		JOIN port_service old_p
			ON old_p.host_id = old_h.id
			AND old_p.port = p.port
			AND old_p.proto = p.proto
		WHERE h.cyc_id = ? AND old_p.state <> p.state
	`, prev, cyc)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var ip, proto, oldState, newState string
		var port int
		if err := rows.Scan(&ip, &port, &proto, &oldState, &newState); err != nil {
			rows.Close()
			return nil, err
		}
		chgs = append(chgs, model.Change{
			Cyc: cyc,
			Ent: "port",
			Key: fmt.Sprintf("%s:%d/%s", ip, port, proto),
			Typ: "state_changed",
			Det: fmt.Sprintf("%s -> %s", oldState, newState),
		})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	rows, err = db.Query(`
		SELECT h.ip, p.port, p.proto, p.service
		FROM port_service p
		JOIN host h ON h.id = p.host_id
		WHERE h.cyc_id = ? AND p.state = 'open'
		AND NOT EXISTS (
			SELECT 1
			FROM port_service current_p
			JOIN host current_h ON current_h.id = current_p.host_id
			WHERE current_h.cyc_id = ?
			AND current_h.ip = h.ip
			AND current_p.port = p.port
			AND current_p.proto = p.proto
		)
	`, prev, cyc)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var ip, proto, svc string
		var port int
		if err := rows.Scan(&ip, &port, &proto, &svc); err != nil {
			rows.Close()
			return nil, err
		}
		chgs = append(chgs, model.Change{
			Cyc: cyc,
			Ent: "port",
			Key: fmt.Sprintf("%s:%d/%s", ip, port, proto),
			Typ: "gone",
			Det: svc,
		})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	findingChanges, err := diffFindings(db, cyc)
	if err != nil {
		return nil, fmt.Errorf("compare findings: %w", err)
	}
	chgs = append(chgs, findingChanges...)

	for _, ch := range chgs {
		err = saveChange(db, ch)
		if err != nil {
			return nil, err
		}
	}
	return chgs, nil
}

// CompareImportedFindings records finding changes for an assessment-only cycle.
func CompareImportedFindings(db *sql.DB, cyc int64) ([]model.Change, error) {
	changes, err := diffFindings(db, cyc)
	if err != nil {
		return nil, err
	}

	for _, change := range changes {
		if err := saveChange(db, change); err != nil {
			return nil, err
		}
	}

	return changes, nil
}

func diffFindings(db *sql.DB, cyc int64) ([]model.Change, error) {
	var prev int64
	err := db.QueryRow(`
		SELECT previous.cyc_id
		FROM assessment_import AS current
		JOIN assessment_import AS previous ON previous.cyc_id < current.cyc_id
		WHERE current.cyc_id = ?
		ORDER BY previous.cyc_id DESC
		LIMIT 1
	`, cyc).Scan(&prev)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	rows, err := db.Query(`
		WITH cycle_findings AS (
			SELECT h.cyc_id, h.ip, e.url, f.typ, COALESCE(f.det, '') AS det
			FROM finding f
			JOIN web_endpoint e ON e.id = f.ep_id
			JOIN host h ON h.id = e.host_id
			WHERE h.cyc_id IN (?, ?)
		),
		current_findings AS (
			SELECT ip, url, typ, det FROM cycle_findings WHERE cyc_id = ?
		),
		previous_findings AS (
			SELECT ip, url, typ, det FROM cycle_findings WHERE cyc_id = ?
		),
		added AS (
			SELECT ip, url, typ, det FROM current_findings
			EXCEPT
			SELECT ip, url, typ, det FROM previous_findings
		),
		removed AS (
			SELECT ip, url, typ, det FROM previous_findings
			EXCEPT
			SELECT ip, url, typ, det FROM current_findings
		)
		SELECT 'new', ip, url, typ, det FROM added
		UNION ALL
		SELECT 'gone', ip, url, typ, det FROM removed
		ORDER BY 1, 2, 3, 4, 5
	`, prev, cyc, cyc, prev)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var changes []model.Change
	for rows.Next() {
		var direction, ip, url, findingType, detail string
		if err := rows.Scan(&direction, &ip, &url, &findingType, &detail); err != nil {
			return nil, err
		}

		changes = append(changes, model.Change{
			Cyc: cyc,
			Ent: "finding",
			Key: fmt.Sprintf("%s %s %s", ip, url, findingType),
			Typ: direction,
			Det: detail,
		})
	}

	return changes, rows.Err()
}

func prevCycle(db *sql.DB, cyc int64) (int64, error) {
	var prev int64
	err := db.QueryRow(`SELECT id FROM scan_cycle WHERE id < ? ORDER BY id DESC LIMIT 1`, cyc).Scan(&prev)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return prev, nil
}

func saveChange(db *sql.DB, ch model.Change) error {
	_, err := db.Exec(`INSERT INTO chg (cyc_id, ent, key, typ, det) VALUES (?,?,?,?,?)`, ch.Cyc, ch.Ent, ch.Key, ch.Typ, ch.Det)
	return err
}
