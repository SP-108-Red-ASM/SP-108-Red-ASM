# SP-108-Red-ASM

## Live assessment intake

ASM can import completed assessment exports, compare findings with the previous
imported assessment, and show changes in the dashboard. Import-only mode reads
the export without running network discovery. Use a separate SQLite database
for this workflow so imported endpoint records stay separate from discovery
history.

### Quick start

From the repository root, build the CLI and create a local demo configuration:

```bash
go build -o /tmp/sp108-asm-cli ./cmd/cli
demo=$(mktemp -d /tmp/sp108-demo.XXXXXX)

cat > "$demo/config.json" <<EOF
{
    "scope": ["127.0.0.1"],
    "db_path": "$demo/live.db",
    "workers": 1
}
EOF

printf 'Demo directory: %s\n' "$demo"
```

An export is a JSON array of endpoints. Each endpoint needs `host_ip`, `url`,
and `findings`. The host IP must be in the configured scope. For example:

```json
[
  {
    "host_ip": "127.0.0.1",
    "url": "http://127.0.0.1:8088/fixture",
    "findings": [
      {
        "Typ": "fixture-A",
        "Det": "Synthetic finding A"
      }
    ]
  }
]
```

Save the example as `"$demo/first.json"`, then import it and start the dashboard:

```bash
SP108_CONFIG="$demo/config.json" /tmp/sp108-asm-cli import "$demo/first.json"
SP108_CONFIG="$demo/config.json" /tmp/sp108-asm-cli browse
```

Open [Scan History](http://localhost:8088/). The root page follows the newest
cycle on refresh. Clicking a cycle keeps that cycle selected.

### Watch for incoming exports

In a second terminal, run this from the repository root, replacing
`/tmp/sp108-demo.XXXXXX` with the demo directory printed above:

```bash
demo=/tmp/sp108-demo.XXXXXX
bash scripts/watch-imports.sh /tmp/sp108-asm-cli \
    "$demo/config.json" "$demo/queue"
```

In a third terminal, set `demo` to the same directory and submit a completed
export with zero findings:

```bash
demo=/tmp/sp108-demo.XXXXXX
printf '[]\n' > "$demo/queue/inbox/002.json.tmp"
mv "$demo/queue/inbox/002.json.tmp" "$demo/queue/inbox/002.json"
```

The rename makes the completed file visible to the worker. The worker moves
successfully imported files to `queue/done`. The dashboard should show Cycle 2
with zero findings and one `gone` change for `fixture-A`.

Use `[]` only for a completed assessment of the same scope that found nothing.
A cycle with no assessment export leaves finding history alone. Each completed
import creates one cycle. If an import fails or is interrupted, check the CLI
output and saved cycles before retrying, since the cycle may already be saved.

### View a dashboard running on the lab VM

The dashboard listens on `127.0.0.1:8088` on the machine running `browse`.
From your local terminal, forward that port over SSH:

```bash
ssh -N -L 18088:127.0.0.1:8088 YOUR_VM_USER@YOUR_VM_HOST
```

Keep the tunnel open and visit [Scan History](http://localhost:18088/).
