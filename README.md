# Syntecxhub CVE Scanner

A lightweight, interactive Python vulnerability/banner scanner built for **Syntecxhub — Cyber Security Task 4 (Project 1)**. It prompts for a target IP/hostname and TCP port(s), attempts service banner grabbing, matches banners against local signatures and optional NVD API v2 lookups, and exports a JSON report (`cve_report.json`).

> **Disclaimer:** Use this tool only on systems, IPs, or lab environments you own or have explicit authorization to test.

## Features
- Interactive prompts for target IP/hostname, TCP port(s) (`1–65535`), and optional NVD API lookup
- TCP banner grabbing (with a basic HTTP `HEAD` probe for ports `80`, `8000`, and `8080`)
- Local signature matching for quick offline checks
- Optional NVD API v2 query for candidate CVEs and severity ratings
- JSON report output saved to `cve_report.json`

## Requirements
- Python 3.9+ (standard library only; no third-party packages required)

## Usage
```bash
python3 cve_scanner.py
