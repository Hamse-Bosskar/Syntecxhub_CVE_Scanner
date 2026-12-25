import json
import socket
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote
from urllib.request import Request, urlopen

LOCAL_SIGNATURES: list[dict[str, Any]] = [
    {
        "contains": "Apache/2.4.49",
        "cve": "CVE-2021-41773",
        "severity": "CRITICAL",
        "notes": "Path traversal and remote code execution in Apache HTTP Server 2.4.49.",
    },
    {
        "contains": "OpenSSH_7.4",
        "cve": "CVE-2016-10009",
        "severity": "MEDIUM",
        "notes": "Older OpenSSH release; review patch level and disable legacy algorithms.",
    },
    {
        "contains": "nginx/1.18.0",
        "cve": "CVE-2021-23017",
        "severity": "HIGH",
        "notes": "Off-by-one DNS resolver vulnerability in older nginx 1.x releases.",
    },
]


def grab_banner(host: str, port: int, timeout: float = 2.0) -> str:
    """Attempt to read the service banner from an open TCP port."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if port in (80, 8080, 8000):
                req = f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode("ascii", errors="ignore")
                sock.sendall(req)
            data = sock.recv(1024)
            return data.decode("utf-8", errors="replace").strip()
    except OSError:
        return ""


def match_local_cves(banner: str) -> list[dict[str, str]]:
    """Compare a service banner against local CVE signatures."""
    findings: list[dict[str, str]] = []
    if not banner:
        return findings
    for sig in LOCAL_SIGNATURES:
        if sig["contains"].lower() in banner.lower():
            findings.append(
                {
                    "source": "local_signatures",
                    "cve": sig["cve"],
                    "severity": sig["severity"],
                    "notes": sig["notes"],
                }
            )
    return findings


def query_nvd_cves(keyword: str, timeout: float = 4.0) -> list[dict[str, str]]:
    """Optional lookup against the NVD API v2 when network access is available."""
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={quote(keyword)}&resultsPerPage=3"
    req = Request(url, headers={"User-Agent": "Syntecxhub-CVE-Scanner/1.0"})
    try:
        with urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        return []

    results: list[dict[str, str]] = []
    for item in payload.get("vulnerabilities", []):
        cve_obj = item.get("cve", {})
        cve_id = cve_obj.get("id", "UNKNOWN")
        descriptions = cve_obj.get("descriptions", [])
        desc = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")

        severity = "UNKNOWN"
        metrics = cve_obj.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(key)
            if entries:
                data = entries[0].get("cvssData", {})
                severity = data.get("baseSeverity") or entries[0].get("baseSeverity") or "UNKNOWN"
                break

        results.append(
            {
                "source": "nvd_api",
                "cve": cve_id,
                "severity": str(severity),
                "notes": desc[:220],
            }
        )
    return results


def parse_ports(raw_ports: str) -> list[int]:
    """Parse a comma-separated list of valid TCP port numbers (1-65535)."""
    ports: list[int] = []
    for part in raw_ports.split(","):
        part = part.strip()
        if part.isdigit():
            port = int(part)
            if 1 <= port <= 65535:
                ports.append(port)
    return ports


def scan_target(host: str, ports: list[int], use_nvd: bool) -> dict[str, Any]:
    """Scan target ports, collect banners, and match possible CVEs."""
    services: list[dict[str, Any]] = []
    for port in ports:
        banner = grab_banner(host, port)
        if not banner:
            continue

        matches = match_local_cves(banner)
        if use_nvd:
            first_line = banner.splitlines()[0]
            keyword = " ".join(first_line.split()[:2])
            if len(keyword) >= 4:
                matches.extend(query_nvd_cves(keyword))

        services.append(
            {
                "port": port,
                "banner": banner.splitlines()[0][:160],
                "possible_cves": matches,
            }
        )

    return {
        "target": host,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "services_found": len(services),
        "services": services,
    }


def main() -> None:
    print("=== Syntecxhub CVE Scanner ===")
    host = input("Enter IP address or hostname (e.g., 127.0.0.1): ").strip()
    if not host:
        print("No IP address provided. Exiting.")
        return

    raw_ports = input("Enter port or ports (e.g., 80 or 22,80,8080): ").strip()
    ports = parse_ports(raw_ports)
    if not ports:
        print("No valid ports provided (1-65535). Exiting.")
        return

    use_nvd = input("Query NVD API? (y/n): ").strip().lower() == "y"

    print(f"\nStarting scan on {host} for ports {ports}...\n")
    report = scan_target(host, ports, use_nvd)

    output_file = "cve_report.json"
    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(json.dumps(report, indent=2))
    print(f"\nReport saved to: {output_file}")


if __name__ == "__main__":
    main()