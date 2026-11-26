# TraceGet

TraceGet is a local security-assessment platform for web-based file delivery
systems, with a Spring Boot API, a React dashboard, and a loopback-only synthetic
document portal. The original Java command-line downloader remains available
separately.

## Platform foundation

### Requirements

- Java 21 or newer
- Maven 3.9 or newer
- PostgreSQL 15 or newer
- Node.js 20 or newer and npm

### Local backend

Start the local-only PostgreSQL database:

```bash
docker compose up -d postgres
```

The local `dev` profile uses the `traceget` database with PostgreSQL's local
`postgres` / `postgres` credentials. Compose and the backend bind to loopback.
The development administrator defaults to `admin` / `admin123`; the profile
also supplies a stable development-only AES key. These defaults are for local
demonstrations only. Environment variables can override them.

Start Spring Boot:

```bash
mvn -pl backend spring-boot:run
```

The `dev` profile is active by default and uses
`jdbc:postgresql://localhost:5432/traceget` unless `DB_URL` is set. Flyway
creates the schema and Hibernate validates it. The health endpoint is
`GET http://127.0.0.1:8080/api/v1/health`. Other API routes use HTTP Basic
authentication.

Identity and authentication routes are rooted at
`/api/v1/targets/{targetId}/identities`; resource ownership and expected
permissions are configured under `/api/v1/targets/{targetId}/resources`.
Assessment configuration and execution are under `/api/v1/assessments`.
Authentication profiles never return credentials; probes keep identity HTTP
sessions isolated and do not follow redirects or send credentials to other
origins. Checks are limited to explicitly configured resources on loopback
targets.

The dashboard's **Targets** page can seed either a vulnerable or secure college
portal demonstration. Both modes use synthetic data and are available only on
the local backend. Configure the seeded identities/resources, then start an
assessment to compare the modes. Current checks include authentication,
cross-identity/role access, HTTP methods and Range requests, cache headers,
redirects, information-disclosure indicators, and the bundled expired-link
fixture. Azure SAS links can be analyzed locally without requesting the URL.
Unconfigured advanced tests are reported as unsupported rather than fabricated.
JSON and HTML reports contain full findings/evidence; PDF is a concise summary.

For production, activate the `prod` profile and configure `DB_URL`,
`DB_USERNAME`, `DB_PASSWORD`, `APP_CORS_ALLOWED_ORIGINS`,
`TRACEGET_ADMIN_USERNAME`, `TRACEGET_ADMIN_PASSWORD`, and
`TRACEGET_ENCRYPTION_KEY` through the deployment environment or secret manager.
Do not use the development credentials, encryption key, or loopback demo as
production configuration.

### Local frontend

```bash
cd frontend
npm install
npm run dev
```

Vite proxies `/api` to `http://127.0.0.1:8080`. Set `TRACEGET_API_ORIGIN` to
change the backend origin during frontend development.

### Build all Java modules

```bash
mvn clean package
```

This builds the Spring Boot application at `backend/target/traceget-backend-1.0.0-SNAPSHOT.jar`
and the original CLI at `legacy-cli/target/termget.jar`. The CLI Java source
files remain in their original locations and are compiled by the dedicated
CLI module without changing their default-package implementation.

The assessment engine records test executions, findings, and sanitized
evidence. HMAC-SHA256 report signing uses the configured application key.

## Existing CLI

The original terminal download manager remains available as `termget`. It
supports parallel downloads using HTTP ranges, sequential fallback, crash
recovery, quarantine, release, and consistency checks.

## 🐧 Linux

### Installation

**Requirements:** Java 21 or newer and `curl`.

Open a terminal and run:

```
curl -fsSL https://raw.githubusercontent.com/Alman8904/terminal-download-manager/master/install.sh | bash
```

The installer downloads and installs termget automatically. No administrator privileges are required.

### Usage

To download a file, run:

```
termget "https://example.com/file.zip"
```

Replace the example URL with a direct download link to the file you want.

Downloaded files are saved in `~/Downloads`.

Optional request flags:

```
termget "https://example.com/file.zip" --referer "https://example.com/" --cookie "name=value; other=value" --header "Accept: application/octet-stream"
```

`--header` may be repeated.

Downloads are first saved in `~/.traceget/quarantine/<id>/` with owner-only permissions
and a `.quarantine` suffix. Use `termget list` to see saved reports, then release a
file with:

```
termget release <id>
termget release <id> --out "/alternate/output/directory"
```

Use `--allow-private` only when intentionally downloading from loopback, link-local,
or private network addresses.

Consistency checks run after the download and are included in the report. Use
`--fast` to skip identity, range-repeat, and post-download consistency checks:

```
termget "https://example.com/file.zip" --fast
```

### Uninstallation

Run:

```
rm -rf "$HOME/.local/share/termget" "$HOME/.local/bin/termget"
```

This removes termget and its launcher but does not delete your downloaded files.

### Troubleshooting

See the [Troubleshooting Guide](https://github.com/Alman8904/terminal-download-manager/blob/master/TROUBLESHOOTING.md#linux).

## 🪟 Windows

### Installation

**Requirement:** Java 21 or newer.

Open PowerShell and run:

```
irm https://raw.githubusercontent.com/Alman8904/terminal-download-manager/master/install.ps1 | iex
```

The installer downloads and installs termget without requiring administrator privileges.

### Usage

To download a file, run this in Command Prompt or PowerShell:

```
termget "https://example.com/file.zip"
```

Replace the example URL with a direct download link to the file you want.

Downloaded files are saved in your Windows Downloads folder.

### Uninstallation

Open PowerShell and run:

```
Remove-Item "$env:LOCALAPPDATA\termget" -Recurse -Force
Remove-Item "$env:USERPROFILE\.local\bin\termget.cmd" -Force -ErrorAction SilentlyContinue
```

This removes termget and its launcher but does not delete your downloaded files. The install directory may remain in your user PATH.

### Troubleshooting

See the [Troubleshooting Guide](https://github.com/Alman8904/terminal-download-manager/blob/master/TROUBLESHOOTING.md#windows).

## Features

- Parallel downloads using Java virtual threads
- Sequential fallback when the server doesn't support range requests
- Live download progress, speed, and ETA
- Crash recovery for parallel downloads
- Automatic saving to the user's Downloads folder

## Requirements

### Linux

- Java 21 or newer
- `curl`
- A compatible Linux distribution

### Windows

- Java 21 or newer
- Windows PowerShell or PowerShell 7 for installation
- Command Prompt or PowerShell for usage
