# DNSBL Checker

A fast, cross‑platform command‑line tool that checks an IP address against multiple DNS-based blocklists (DNSBLs) and prints a structured JSON report. Prebuilt, statically linked binaries for all major platforms are available in the Releases section.

## Features
- Parallel checks against several popular DNSBL providers
- Custom DNS resolver selection via a simple flag
- Clean, machine‑readable JSON output with summary statistics
- Sensible defaults and timeouts
- Single self‑contained binary; no external services required to run

## Download (prebuilt binaries)
Grab the latest release for your OS/architecture from the Releases page, extract it, and run the executable:
- Linux (x86_64, arm64, armv7, etc.)
- macOS (Apple Silicon and Intel)
- Windows (x86_64, arm64)
- FreeBSD and other common GOOS/GOARCH targets

Tip: On Unix-like systems you may need to make the file executable:
