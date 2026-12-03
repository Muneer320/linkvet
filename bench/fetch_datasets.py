#!/usr/bin/env python3
"""Build the labeled LinkVet benchmark sets from public feeds.

Writes bench/datasets/items.jsonl and bench/datasets/manifest.json.
Nothing here is installed or executed. Package rows are names only.
URL rows are the feed URLs themselves; LinkVet fetches them later as text.
"""

from __future__ import annotations

import csv
import io
import json
import random
import re
import tarfile
import urllib.request
import zipfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "datasets"
RAW = Path("/tmp/linkvet-bench")
RETRIEVED = datetime.now(timezone.utc).strftime("%Y-%m-%d")
SEED = 20261203

NPM_NAME = re.compile(r"^(?:@[a-z0-9-~][a-z0-9-._~]*/)?[a-z0-9-~][a-z0-9-._~]*$", re.I)
PYPI_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
MULTI_TLDS = ("co.uk", "org.uk", "ac.uk", "com.au", "net.au", "co.jp", "com.br", "com.mx", "co.nz", "co.za", "com.sg", "co.in", "com.tr", "co.kr")

# Repositories named in public malware reports. Most have since been deleted;
# the runner records a miss as not-found rather than inventing a verdict.
BAD_REPOS = [
    ("soulkeeper500/soulkeeper500", "https://research.checkpoint.com/2024/stargazers-ghost-network/"),
    ("Minori702/Trovo-Toolkit", "https://research.checkpoint.com/2024/stargazers-ghost-network/"),
    ("arbipad/creator", "https://research.checkpoint.com/2024/stargazers-ghost-network/"),
    ("bludmooncutie2/bludmooncutie2", "https://research.checkpoint.com/2024/stargazers-ghost-network/"),
    ("witch12138/test", "https://research.checkpoint.com/2024/stargazers-ghost-network/"),
    ("xumuk71discoatoh/xumuk71discoatoh", "https://research.checkpoint.com/2024/stargazers-ghost-network/"),
    ("zigzagcharming643/zigzagcharming643", "https://research.checkpoint.com/2024/stargazers-ghost-network/"),
    ("A1phaD3v/Oringo-Client", "https://research.checkpoint.com/2025/minecraft-mod-malware-stargazers/"),
    ("AlphaPigeonDev/Polar-Client", "https://research.checkpoint.com/2025/minecraft-mod-malware-stargazers/"),
    ("AlphaPigeonDev/Skyblock-Extras", "https://research.checkpoint.com/2025/minecraft-mod-malware-stargazers/"),
    ("P1geonD3v/Funny-Map-Extras", "https://research.checkpoint.com/2025/minecraft-mod-malware-stargazers/"),
    ("P1geonD3v/Taunahi-V3", "https://research.checkpoint.com/2025/minecraft-mod-malware-stargazers/"),
]


def fetch(url: str, timeout: int = 40) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "linkvet-bench/0.1 (static dataset; no execution)"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def registrable(host: str) -> str:
    host = host.lower().strip(".").split(":")[0]
    if host.startswith("www."):
        host = host[4:]
    for suffix in MULTI_TLDS:
        if host == suffix or host.endswith("." + suffix):
            labels = host.split(".")
            extra = suffix.count(".") + 1
            return ".".join(labels[-(extra + 1) :]) if len(labels) > extra else host
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def valid_url(raw: str) -> str | None:
    raw = raw.strip()
    if not raw.startswith(("http://", "https://")):
        return None
    if len(raw) > 2000 or " " in raw:
        return None
    try:
        from urllib.parse import urlsplit

        parts = urlsplit(raw)
    except ValueError:
        return None
    host = parts.hostname or ""
    if not host or host in {"localhost", "0.0.0.0"} or host.endswith(".local"):
        return None
    return raw


def sample_ids(path: Path, newest: int, spread: int) -> list[str]:
    ids: list[str] = []
    with path.open() as handle:
        for line in handle:
            pieces = line.strip().split(",")
            if len(pieces) < 2 or not pieces[-1].startswith("MAL-"):
                continue
            ids.append(pieces[-1])
    if not ids:
        return []
    picked = ids[:newest]
    rest = ids[newest:]
    if rest and spread:
        step = max(1, len(rest) // spread)
        picked.extend(rest[::step][:spread])
    seen: set[str] = set()
    out: list[str] = []
    for item in picked:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def osv_names(ecosystem: str, ids: list[str], limit: int) -> list[dict[str, str]]:
    def one(osv_id: str) -> dict[str, str] | None:
        url = f"https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/{osv_id}.json"
        try:
            payload = json.loads(fetch(url, timeout=25))
        except Exception:
            return None
        names: list[str] = []
        for affected in payload.get("affected") or []:
            package = affected.get("package") or {}
            name = package.get("name")
            if isinstance(name, str) and name.strip():
                names.append(name.strip())
        if not names:
            return None
        return {"id": osv_id, "name": names[0], "summary": str(payload.get("summary") or "")[:180]}

    found: list[dict[str, str]] = []
    seen: set[str] = set()
    with ThreadPoolExecutor(max_workers=12) as pool:
        futures = [pool.submit(one, osv_id) for osv_id in ids]
        for future in as_completed(futures):
            row = future.result()
            if not row:
                continue
            key = row["name"].lower()
            if key in seen:
                continue
            seen.add(key)
            found.append(row)
            if len(found) >= limit:
                break
    return found[:limit]


def top_npm(limit: int) -> list[tuple[str, int]]:
    archive = RAW / "download-counts.tgz"
    if not archive.exists():
        archive.write_bytes(fetch("https://registry.npmjs.org/download-counts/-/download-counts-2.20260901.0.tgz", timeout=180))
    with tarfile.open(archive, "r:gz") as tar:
        member = next(item for item in tar.getmembers() if item.name.endswith("counts.json"))
        extracted = tar.extractfile(member)
        if extracted is None:
            raise RuntimeError("counts.json missing from download-counts tarball")
        counts = json.loads(extracted.read().decode("utf-8"))
    ranked = sorted(counts.items(), key=lambda item: item[1], reverse=True)
    return [(name, int(count)) for name, count in ranked[: limit + 40]]


def top_pypi(limit: int) -> tuple[str, list[tuple[str, int]]]:
    payload = json.loads((RAW / "top-pypi.json").read_text())
    updated = str(payload.get("last_update") or "")
    rows = [(row["project"], int(row["download_count"])) for row in payload["rows"][: limit + 40]]
    return updated, rows


def read_openphish() -> list[str]:
    path = Path("/tmp/openphish.txt")
    if not path.exists():
        path.write_bytes(fetch("https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"))
    return [line.strip() for line in path.read_text(errors="replace").splitlines() if line.strip()]


def read_phishtank() -> list[str]:
    urls: list[str] = []
    with (RAW / "phishtank.csv").open(newline="", errors="replace") as handle:
        for row in csv.DictReader(handle):
            if (row.get("verified") or "").lower() != "yes":
                continue
            if (row.get("online") or "").lower() != "yes":
                continue
            url = row.get("url") or ""
            if url:
                urls.append(url)
    return urls


def read_tranco() -> list[str]:
    with zipfile.ZipFile(RAW / "tranco.zip") as archive:
        name = archive.namelist()[0]
        text = io.TextIOWrapper(archive.open(name), encoding="utf-8", errors="replace")
        domains: list[str] = []
        for line in text:
            parts = line.strip().split(",")
            if len(parts) >= 2 and parts[1]:
                domains.append(parts[1].strip().lower())
            if len(domains) >= 800:
                break
        return domains


def tranco_list_id() -> str:
    try:
        payload = json.loads(fetch("https://tranco-list.eu/api/lists/date/latest", timeout=20))
    except Exception as err:
        return f"unavailable ({err})"
    return f"{payload.get('list_id', '')} date={payload.get('date', '')} available={payload.get('available_on', '')}"


def github_top(limit: int) -> list[str]:
    url = f"https://api.github.com/search/repositories?q=stars:%3E20000&sort=stars&order=desc&per_page={limit}"
    payload = json.loads(fetch(url, timeout=30))
    names: list[str] = []
    for item in payload.get("items") or []:
        full = item.get("full_name")
        if isinstance(full, str) and "/" in full:
            names.append(full)
    return names


def pick_urls(candidates: list[str], limit: int, per_domain: int, rng: random.Random, used_domains: set[str] | None = None) -> list[str]:
    rng.shuffle(candidates)
    counts: dict[str, int] = defaultdict(int)
    ip_count = 0
    chosen: list[str] = []
    seen: set[str] = set()
    for raw in candidates:
        url = valid_url(raw)
        if not url or url in seen:
            continue
        from urllib.parse import urlsplit

        host = (urlsplit(url).hostname or "").lower()
        domain = registrable(host)
        if used_domains is not None and domain in used_domains:
            continue
        if counts[domain] >= per_domain:
            continue
        is_ip = bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host)) or ":" in host
        if is_ip:
            if ip_count >= 15:
                continue
            ip_count += 1
        counts[domain] += 1
        seen.add(url)
        chosen.append(url)
        if len(chosen) >= limit:
            break
    return chosen


def item(label: str, category: str, ecosystem: str, target: str, source: str, source_url: str, source_date: str, detail: str) -> dict[str, str]:
    key = target.lower()
    return {
        "id": f"{label}:{category}:{ecosystem}:{key}",
        "label": label,
        "category": category,
        "ecosystem": ecosystem,
        "target": target,
        "source": source,
        "source_url": source_url,
        "source_date": source_date,
        "retrieved": RETRIEVED,
        "detail": detail,
    }


def main() -> None:
    rng = random.Random(SEED)
    DATA.mkdir(parents=True, exist_ok=True)
    notes: list[str] = []

    print("resolving OSV malicious package names")
    npm_ids = sample_ids(RAW / "npm-modified.csv", newest=120, spread=280)
    pypi_ids = sample_ids(RAW / "pypi-modified.csv", newest=60, spread=140)
    bad_npm = osv_names("npm", npm_ids, 200)
    bad_pypi = osv_names("PyPI", pypi_ids, 100)
    bad_npm = [row for row in bad_npm if NPM_NAME.match(row["name"])]
    bad_pypi = [row for row in bad_pypi if PYPI_NAME.match(row["name"])]
    bad_npm_names = {row["name"].lower() for row in bad_npm}
    bad_pypi_names = {row["name"].lower() for row in bad_pypi}

    print("ranking good packages")
    npm_ranked = top_npm(260)
    pypi_updated, pypi_ranked = top_pypi(160)
    good_npm = [(name, count) for name, count in npm_ranked if name.lower() not in bad_npm_names and NPM_NAME.match(name)][:200]
    good_pypi = [(name, count) for name, count in pypi_ranked if name.lower() not in bad_pypi_names and PYPI_NAME.match(name)][:120]
    overlap_npm = [name for name, _count in npm_ranked[:260] if name.lower() in bad_npm_names]
    if overlap_npm:
        notes.append("Excluded from known-good npm because the same name is in the OSV malicious sample: " + ", ".join(overlap_npm))

    print("sampling urls")
    phish_domains: set[str] = set()
    openphish = pick_urls(read_openphish(), 110, 2, rng)
    phish = pick_urls(read_phishtank(), 80, 1, rng)
    from urllib.parse import urlsplit

    for url in openphish + phish:
        phish_domains.add(registrable(urlsplit(url).hostname or ""))
    tranco = []
    for domain in read_tranco():
        if domain in phish_domains or domain in {"localhost"}:
            continue
        tranco.append(f"https://{domain}/")
        if len(tranco) >= 180:
            break

    print("github lists")
    try:
        good_repos = github_top(40)
    except Exception as err:
        notes.append(f"GitHub search failed ({err}). Known-good repos fell back to an empty list.")
        good_repos = []

    rows: list[dict[str, str]] = []
    for row in bad_npm:
        rows.append(item("bad", "package", "npm", f"npm install {row['name']}", "osv.dev malicious npm (MAL-*) via ossf/malicious-packages", f"https://osv.dev/vulnerability/{row['id']}", RETRIEVED, row["id"]))
    for row in bad_pypi:
        rows.append(item("bad", "package", "pypi", f"pip install {row['name']}", "osv.dev malicious PyPI (MAL-*) via ossf/malicious-packages", f"https://osv.dev/vulnerability/{row['id']}", RETRIEVED, row["id"]))
    for url in openphish:
        rows.append(item("bad", "url", "url", url, "OpenPhish community feed", "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt", RETRIEVED, "community feed"))
    for url in phish:
        rows.append(item("bad", "url", "url", url, "PhishTank verified online", "https://data.phishtank.com/data/online-valid.csv", RETRIEVED, "verified=yes online=yes"))
    for full, source in BAD_REPOS:
        rows.append(item("bad", "repo", "github", f"https://github.com/{full}", "Check Point Research Stargazers Ghost Network reports", source, "2024-07-24" if "2024" in source else "2025-06-18", full))
    for name, count in good_npm:
        rows.append(item("good", "package", "npm", f"npm install {name}", "nice-registry/download-counts monthly downloads", "https://www.npmjs.com/package/download-counts", "2026-09-01", f"{count} monthly downloads in download-counts@2.20260901.0"))
    for name, count in good_pypi:
        rows.append(item("good", "package", "pypi", f"pip install {name}", "Hugovk top PyPI packages, last 30 days", "https://hugovk.dev/top-pypi-packages/top-pypi-packages-30-days.min.json", pypi_updated[:10], f"{count} downloads"))
    tranco_note = tranco_list_id()
    for url in tranco:
        rows.append(item("good", "url", "url", url, "Tranco top sites", "https://tranco-list.eu/top-1m.csv.zip", RETRIEVED, tranco_note))
    for full in good_repos:
        rows.append(item("good", "repo", "github", f"https://github.com/{full}", "GitHub search, stars>20000, sorted by stars", "https://api.github.com/search/repositories?q=stars:%3E20000&sort=stars", RETRIEVED, full))

    # One row per id.
    deduped: list[dict[str, str]] = []
    seen_ids: set[str] = set()
    for row in rows:
        if row["id"] in seen_ids:
            continue
        seen_ids.add(row["id"])
        deduped.append(row)

    path = DATA / "items.jsonl"
    with path.open("w") as handle:
        for row in deduped:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")

    def tally(pred) -> int:
        return sum(1 for row in deduped if pred(row))

    notes.append("URLhaus downloads returned HTTP 410 and the recent-URL API returned HTTP 401 on 2026-12-03, so URLhaus is not in this set.")
    notes.append("PhishTank's public verified-online dump was reachable without an application key on this date.")
    notes.append("The academic Stargazer Ghost Network lists are mostly deleted repositories. This set keeps the repositories still named in the Check Point write-ups.")
    notes.append("GitHub unauthenticated core limit is 60 requests/hour. The runner scores as many repositories as that budget allows and marks the rest skipped.")
    manifest = {
        "retrieved": RETRIEVED,
        "seed": SEED,
        "split": "sha256(id) first byte mod 10 < 3 is test (about 30%), the rest train. The split is applied at score time, not by reordering this file.",
        "counts": {
            "total": len(deduped),
            "bad": tally(lambda row: row["label"] == "bad"),
            "good": tally(lambda row: row["label"] == "good"),
            "bad_npm": tally(lambda row: row["label"] == "bad" and row["ecosystem"] == "npm"),
            "bad_pypi": tally(lambda row: row["label"] == "bad" and row["ecosystem"] == "pypi"),
            "bad_url": tally(lambda row: row["label"] == "bad" and row["category"] == "url"),
            "bad_repo": tally(lambda row: row["label"] == "bad" and row["category"] == "repo"),
            "good_npm": tally(lambda row: row["label"] == "good" and row["ecosystem"] == "npm"),
            "good_pypi": tally(lambda row: row["label"] == "good" and row["ecosystem"] == "pypi"),
            "good_url": tally(lambda row: row["label"] == "good" and row["category"] == "url"),
            "good_repo": tally(lambda row: row["label"] == "good" and row["category"] == "repo"),
        },
        "sources": [
            {"name": "osv.dev MAL npm", "url": "https://osv-vulnerabilities.storage.googleapis.com/npm/modified_id.csv", "date": RETRIEVED, "note": "IDs sampled across the index, then resolved to package names. Fed by ossf/malicious-packages."},
            {"name": "osv.dev MAL PyPI", "url": "https://osv-vulnerabilities.storage.googleapis.com/PyPI/modified_id.csv", "date": RETRIEVED, "note": "Same method as npm."},
            {"name": "OpenPhish community feed", "url": "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt", "date": RETRIEVED, "note": "At most two URLs per registrable domain."},
            {"name": "PhishTank verified online", "url": "https://data.phishtank.com/data/online-valid.csv", "date": RETRIEVED, "note": "verified=yes and online=yes."},
            {"name": "URLhaus", "url": "https://urlhaus.abuse.ch/downloads/text/", "date": RETRIEVED, "note": "Not included. Downloads HTTP 410, API HTTP 401."},
            {"name": "Check Point Stargazers Ghost Network", "url": "https://research.checkpoint.com/2024/stargazers-ghost-network/", "date": "2024-07-24", "note": "Repositories named in the report and the 2025 Minecraft follow-up."},
            {"name": "download-counts", "url": "https://registry.npmjs.org/download-counts/-/download-counts-2.20260901.0.tgz", "date": "2026-09-01", "note": "Top packages by monthly downloads."},
            {"name": "Top PyPI packages", "url": "https://hugovk.dev/top-pypi-packages/top-pypi-packages-30-days.min.json", "date": pypi_updated, "note": "Last 30 days of downloads."},
            {"name": "Tranco", "url": "https://tranco-list.eu/top-1m.csv.zip", "date": RETRIEVED, "note": tranco_note},
            {"name": "GitHub search", "url": "https://api.github.com/search/repositories?q=stars:%3E20000&sort=stars", "date": RETRIEVED, "note": "Highest-starred public repositories."},
        ],
        "notes": notes,
        "method": "Static metadata and page text only. Packages are not installed. Repositories are not cloned. Pages are not executed.",
    }
    (DATA / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps(manifest["counts"], indent=2))
    print("notes:")
    for note in notes:
        print("-", note)


if __name__ == "__main__":
    main()
