# AegisRust

Toolkit **Blue Team** untuk AI agent, ditulis dalam Rust, diekspos lewat **Model Context Protocol (MCP)**.
Murni defensif: tidak ada pemindaian keluar, eksploitasi, atau hack-back.

*English: a defensive-only blue-team toolkit for AI agents, written in Rust and exposed over MCP.
The model never holds authority: a deterministic policy engine decides, humans approve risky actions.*

## Isi

| Crate | Fungsi |
|---|---|
| `core-guardrails` | policy engine (dry-run default, allowlist, TTL, circuit breaker), token persetujuan manusia (HMAC, sekali pakai), sanitasi anti prompt-injection |
| `skill-network-edge` | blokir IP/subnet sementara via nftables (JSON, timeout kernel), guard false-positive (shared NAT), builder request Cloudflare |
| `skill-app-api` | deteksi SQLi/XSS/SSRF/path traversal/command injection dari log (skor komposit, linear-time), pencabutan JWT |
| `skill-database` | analisis risiko SQL berbasis AST (`sqlparser`), cancel/terminate sesi, role read-only sementara (PostgreSQL) |
| `skill-host-container` | FIM (BLAKE3), proses mencurigakan dari `/proc`, karantina Docker/Pod tanpa membunuh workload |
| `mcp-server` | `aegis-mcp-server` (18 tool; stdio dan HTTP + bearer) dan `aegis-approve` (CLI persetujuan manusia) |
| `skills/aegisrust` | **Skill untuk AI agent**: prosedur kerja, aturan keras, referensi tool, playbook |

## Mulai cepat

```bash
cargo build --release -p mcp-server
python3 scripts/smoke_mcp.py target/release/aegis-mcp-server    # uji end-to-end
```

Daftarkan ke agent (contoh Claude Code):

```bash
claude mcp add aegis -- /path/to/target/release/aegis-mcp-server --config config/policy.example.toml
```

Beri agent skill-nya: salin `skills/aegisrust/` ke direktori skills agent Anda
(mis. `~/.claude/skills/aegisrust/`) atau arahkan agent ke `skills/aegisrust/SKILL.md`.

## Keamanan secara bawaan

* Mulai dalam **dry-run**. Mode live butuh empat sinyal: `dry_run = false` di config, flag `--live`,
  `AEGIS_CONFIRM_LIVE=I_UNDERSTAND_THE_RISK`, dan `AEGIS_HITL_SECRET` (>= 32 byte).
* Aksi berisiko tinggi butuh token dari manusia, terikat ke satu aksi dan satu target, kedaluwarsa, sekali pakai:

  ```bash
  AEGIS_HITL_SECRET=... aegis-approve --action db_terminate_session --target pid:4242 --ttl 300
  ```
* Target terlindungi (loopback, private, link-local, metadata cloud, IPv6-mapped, role kritis, CIDR Anda) tidak bisa disentuh AI.
* Semua teks dari penyerang melewati sanitizer dan dibungkus envelope bernonce acak.
* HTTP: hanya bind loopback, wajib `AEGIS_HTTP_TOKEN`, validasi `Host`. Pasang reverse proxy TLS di depannya.

Detail: [SECURITY.md](SECURITY.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [lab/README.md](lab/README.md).

## Status jujur

Terverifikasi: 92 unit test, test nftables nyata di network namespace, smoke test MCP (stdio), uji HTTP auth, `clippy -D warnings`.
Diuji terhadap layanan nyata (lab, 8 Des 2026): PostgreSQL 17 (inspect, cancel, terminate dengan token, replay ditolak, role read-only + auto-revert) dan karantina Docker. **Belum** diuji nyata: `kubectl`/Kubernetes.
Belum ada: rate limit dinamis, honeypot, MySQL/Redis, eksekusi WAF API. Lihat daftar lengkap di `SECURITY.md`.

## Lisensi

Apache-2.0
