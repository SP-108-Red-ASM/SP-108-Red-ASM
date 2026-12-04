package report

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"strconv"
	"time"
)

type dashboardRow struct {
	Label  string
	Value  string
	Detail string
}

type dashboardCycle struct {
	ID       int64
	Started  string
	Hosts    int
	Findings int
	Changes  int
}

type dashboardPage struct {
	Cycles   []dashboardCycle
	Selected int64
	Rows     []dashboardRow
}

var dashboard = template.Must(template.New("dashboard").Parse(`<!doctype html>
<html lang="en">
<head>
<meta http-equiv="refresh" content="5">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="5">
<title>SP-108 Scan History</title>
<style>
	body { font: 1rem system-ui, sans-serif; color: #182234; background: #f3f6fa; margin: 0; }
	main { max-width: 68rem; margin: auto; padding: 1.5rem; }
	section { background: white; border: 1px solid #d4dce7; border-radius: .5rem; padding: 1rem; margin-block: 1rem; overflow-x: auto; }
	table { width: 100%; border-collapse: collapse; }
	th, td { text-align: left; padding: .65rem; border-bottom: 1px solid #e1e6ee; vertical-align: top; overflow-wrap: anywhere; }
	a { color: #174b96; }
	tr.selected { background: #e7effc; }
</style>
</head>
<body><main>
<h1>SP-108 Scan History</h1>
<section>
<h2>Saved cycles</h2>
{{if .Cycles}}
<table>
<thead><tr><th>Cycle</th><th>Started</th><th>Hosts</th><th>Findings</th><th>Changes</th></tr></thead>
<tbody>
{{range .Cycles}}
<tr{{if eq .ID $.Selected}} class="selected"{{end}}>
<td><a href="/?cycle={{.ID}}">Cycle {{.ID}}</a></td>
<td>{{.Started}}</td><td>{{.Hosts}}</td><td>{{.Findings}}</td><td>{{.Changes}}</td>
</tr>
{{end}}
</tbody>
</table>
{{else}}<p>No saved cycles.</p>{{end}}
</section>
{{if .Selected}}
<section>
<h2>Cycle {{.Selected}}</h2>
{{if .Rows}}
<table>
<thead><tr><th>Category</th><th>Asset</th><th>Details</th></tr></thead>
<tbody>
{{range .Rows}}
<tr><td>{{.Label}}</td><td>{{.Value}}</td><td>{{.Detail}}</td></tr>
{{end}}
</tbody>
</table>
{{else}}<p>No saved records for this cycle.</p>{{end}}
</section>
{{end}}
</main></body></html>`))

func ServeDashboard(db *sql.DB) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "Use GET to view scan history.", http.StatusMethodNotAllowed)
			return
		}

		var requested int64
		if value := r.URL.Query().Get("cycle"); value != "" {
			id, err := strconv.ParseInt(value, 10, 64)
			if err != nil || id <= 0 {
				http.Error(w, "Cycle ID must be a positive integer.", http.StatusBadRequest)
				return
			}
			requested = id
		}

		page, err := loadDashboard(r.Context(), db, requested)
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "Scan cycle does not exist.", http.StatusNotFound)
			return
		}
		if err != nil {
			log.Printf("load scan history: %v", err)
			http.Error(w, "Could not load scan history.", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := dashboard.Execute(w, page); err != nil {
			log.Printf("render scan history: %v", err)
		}
	})

	listener, err := net.Listen("tcp", "127.0.0.1:8088")
	if err != nil {
		return fmt.Errorf("start dashboard: %w", err)
	}
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	fmt.Printf("Scan history: http://%s\n", listener.Addr())
	return server.Serve(listener)
}

func loadDashboard(ctx context.Context, db *sql.DB, requested int64) (dashboardPage, error) {
	var page dashboardPage
	cycles, err := db.QueryContext(ctx, `
		SELECT c.id, CAST(c.started_at AS TEXT),
			(SELECT COUNT(*) FROM host h WHERE h.cyc_id = c.id),
			(SELECT COUNT(*) FROM finding f
			 JOIN web_endpoint e ON e.id = f.ep_id
			 JOIN host h ON h.id = e.host_id WHERE h.cyc_id = c.id),
			(SELECT COUNT(*) FROM chg WHERE cyc_id = c.id)
		FROM scan_cycle c
		ORDER BY c.id DESC
	`)
	if err != nil {
		return page, err
	}
	defer cycles.Close()

	for cycles.Next() {
		var cycle dashboardCycle
		if err := cycles.Scan(&cycle.ID, &cycle.Started, &cycle.Hosts, &cycle.Findings, &cycle.Changes); err != nil {
			return page, err
		}
		page.Cycles = append(page.Cycles, cycle)
		if cycle.ID == requested {
			page.Selected = cycle.ID
		}
	}
	if err := cycles.Err(); err != nil {
		return page, err
	}
	if requested != 0 && page.Selected == 0 {
		return page, sql.ErrNoRows
	}
	if len(page.Cycles) == 0 {
		return page, nil
	}
	if page.Selected == 0 {
		page.Selected = page.Cycles[0].ID
	}

	rows, err := db.QueryContext(ctx, `
		SELECT 'Host', h.ip, h.state FROM host h WHERE h.cyc_id = ?1
		UNION ALL
		SELECT 'Port', h.ip || ' ' || p.port || '/' || p.proto,
			trim(p.state || ' ' || p.service || ' ' || COALESCE(p.version, ''))
		FROM port_service p JOIN host h ON h.id = p.host_id WHERE h.cyc_id = ?1
		UNION ALL
		SELECT 'Finding', e.url, f.typ || ' ' || COALESCE(f.det, '')
		FROM finding f JOIN web_endpoint e ON e.id = f.ep_id
		JOIN host h ON h.id = e.host_id WHERE h.cyc_id = ?1
		UNION ALL
		SELECT 'Change', key, typ || ' ' || COALESCE(det, '') FROM chg WHERE cyc_id = ?1
		ORDER BY 1, 2, 3
	`, page.Selected)
	if err != nil {
		return page, err
	}
	defer rows.Close()

	for rows.Next() {
		var row dashboardRow
		if err := rows.Scan(&row.Label, &row.Value, &row.Detail); err != nil {
			return page, err
		}
		page.Rows = append(page.Rows, row)
	}
	return page, rows.Err()
}
