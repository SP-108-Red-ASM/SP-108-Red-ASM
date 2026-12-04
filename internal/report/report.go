package report

import (
	"SP_108_Red_ASM/internal/model"
	"database/sql"
	"fmt"
)

func Report(db *sql.DB, cyc int64, chgs []model.Change) error {
	if len(chgs) == 0 {
		fmt.Printf("cycle %d: no changes detected\n", cyc)
	}
	for _, ch := range chgs {
		fmt.Printf("cycle %d [%s] %s %s: %s\n", cyc, ch.Typ, ch.Ent, ch.Key, ch.Det)
	}

	rows, err := db.Query(`
		SELECT e.url, f.typ, COALESCE(f.det, '')
		FROM finding f
		JOIN web_endpoint e ON e.id = f.ep_id
		JOIN host h ON h.id = e.host_id
		WHERE h.cyc_id = ?
		ORDER BY e.url, f.id
	`, cyc)
	if err != nil {
		return fmt.Errorf("read findings for cycle %d: %w", cyc, err)
	}
	defer rows.Close()

	n := 0
	for rows.Next() {
		var endpoint, kind, detail string
		if err := rows.Scan(&endpoint, &kind, &detail); err != nil {
			return err
		}
		fmt.Printf("cycle %d finding [%s] %s", cyc, kind, endpoint)
		if detail != "" {
			fmt.Printf(" (%s)", detail)
		}
		fmt.Println()
		n++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if n == 0 {
		fmt.Printf("cycle %d: no findings recorded\n", cyc)
	}
	if n > 0 {
		fmt.Printf("ALERT: cycle %d has %d finding(s)\n", cyc, n)
	}
	return nil
}

// SavedCycle reports the findings and changes recorded for an existing cycle.
func SavedCycle(db *sql.DB, cycleID int64) error {
	var id int64
	err := db.QueryRow(`SELECT id FROM scan_cycle WHERE id = ?`, cycleID).Scan(&id)
	if err == sql.ErrNoRows {
		return fmt.Errorf("scan cycle %d does not exist", cycleID)
	}
	if err != nil {
		return fmt.Errorf("look up scan cycle %d: %w", cycleID, err)
	}

	rows, err := db.Query(`
		SELECT id, ent, key, typ, COALESCE(det, '')
		FROM chg
		WHERE cyc_id = ?
		ORDER BY id
	`, id)
	if err != nil {
		return fmt.Errorf("read changes for cycle %d: %w", id, err)
	}
	defer rows.Close()

	var changes []model.Change
	for rows.Next() {
		change := model.Change{Cyc: id}
		if err := rows.Scan(&change.ID, &change.Ent, &change.Key, &change.Typ, &change.Det); err != nil {
			return err
		}
		changes = append(changes, change)
	}
	if err := rows.Err(); err != nil {
		return err
	}

	return Report(db, id, changes)
}
