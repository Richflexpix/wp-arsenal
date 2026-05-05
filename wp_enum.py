#!/usr/bin/env python3
"""
wp_enum.py
Comprehensive WordPress enumeration — users, plugins, themes, xmlrpc, sitemaps,
backup files, and exposed sensitive paths.

Usage:
    python wp_enum.py -t https://example.com
    python wp_enum.py -l targets.txt --out results/
    python wp_enum.py -t https://example.com --full
"""
import argparse, json, sys
from pathlib import Path
from urllib.parse import urljoin

try:
    import requests
    requests.packages.urllib3.disable_warnings()
except ImportError:
    sys.exit("pip install requests")

TIMEOUT = 15
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"

SENSITIVE_PATHS = [
    "/wp-login.php", "/xmlrpc.php", "/wp-json/", "/wp-json/wp/v2/users",
    "/wp-content/debug.log", "/wp-config.php.bak", "/wp-config.php~",
    "/wp-config-backup.php", "/.env", "/.git/config",
    "/wp-content/uploads/", "/wp-content/mu-plugins/",
    "/wp-content/cache/", "/wp-includes/", "/wp-admin/",
    "/backup.zip", "/backup.tar.gz", "/site.zip",
    "/wp-snapshots/db.sql", "/database.sql", "/db.sql",
    "/error_log", "/php_errorlog", "/logs/error.log",
    "/wp-content/plugins/duplicator/installer.php",
    "/wp-content/plugins/wp-file-manager/readme.txt",
    "/wp-admin/install.php", "/wp-admin/setup-config.php",
    "/server-status", "/server-info", "/.htpasswd",
    "/sitemap.xml", "/sitemap_index.xml", "/wp-sitemap.xml",
    "/robots.txt", "/ads.txt", "/security.txt",
]

POPULAR_PLUGINS = [
    "woocommerce", "wordfence", "contact-form-7", "yoast-seo",
    "elementor", "wpforms-lite", "akismet", "jetpack",
    "all-in-one-seo-pack", "really-simple-ssl", "updraftplus",
    "wp-super-cache", "w3-total-cache", "mailchimp-for-wp",
    "wordpress-seo", "duplicator", "wp-file-manager",
    "wp-mail-smtp", "litespeed-cache", "advanced-custom-fields",
]


def get_session():
    s = requests.Session()
    s.verify = False
    s.headers["User-Agent"] = UA
    return s


def check_path(base: str, path: str, session) -> dict | None:
    url = base.rstrip("/") + path
    try:
        r = session.get(url, timeout=TIMEOUT, allow_redirects=True)
        if r.status_code not in (404, 410):
            return {"url": url, "status": r.status_code, "size": len(r.content),
                    "content_type": r.headers.get("Content-Type", "")[:80]}
    except Exception:
        pass
    return None


def enumerate_users_rest(base: str, session) -> list:
    users = []
    try:
        r = session.get(f"{base}/wp-json/wp/v2/users?per_page=100", timeout=TIMEOUT)
        if r.status_code == 200:
            for u in r.json():
                users.append({
                    "id": u.get("id"), "slug": u.get("slug"),
                    "name": u.get("name"), "link": u.get("link"),
                })
    except Exception:
        pass
    return users


def enumerate_users_sitemap(base: str, session) -> list:
    users = []
    for sm in ["/wp-sitemap-users-1.xml", "/wp-sitemap.xml"]:
        try:
            r = session.get(base + sm, timeout=TIMEOUT)
            if r.status_code == 200 and "author" in r.text:
                import re
                found = re.findall(r"/author/([^/<\"]+)", r.text)
                users.extend([{"slug": u, "source": "sitemap"} for u in set(found)])
        except Exception:
            pass
    return users


def enumerate_plugins(base: str, plugins: list, session) -> list:
    found = []
    for plugin in plugins:
        url = f"{base}/wp-content/plugins/{plugin}/readme.txt"
        try:
            r = session.get(url, timeout=TIMEOUT)
            if r.status_code == 200:
                import re
                ver = re.search(r"Stable tag:\s*([^\s\r\n]+)", r.text)
                found.append({"plugin": plugin, "version": ver.group(1) if ver else "unknown", "url": url})
                print(f"  [+] Plugin: {plugin} v{ver.group(1) if ver else '?'}")
        except Exception:
            pass
    return found


def probe(base: str, full: bool, out_dir: Path) -> dict:
    base = base.rstrip("/")
    domain = base.replace("https://","").replace("http://","").strip("/")
    print(f"\n{'='*65}\n[*] {base}")
    session = get_session()
    result = {"domain": domain, "base": base, "users": [], "plugins": [],
              "sensitive_paths": [], "xmlrpc": False, "wp_version": None}

    # Users via REST API
    users = enumerate_users_rest(base, session)
    sitemap_users = enumerate_users_sitemap(base, session)
    result["users"] = users + [u for u in sitemap_users if u.get("slug") not in [x.get("slug") for x in users]]
    print(f"  [+] Users (REST): {len(users)} | Sitemap: {len(sitemap_users)}")
    for u in result["users"]:
        print(f"      ID={u.get('id','-')} slug={u.get('slug')} name={u.get('name','-')}")

    # xmlrpc check
    try:
        r = session.get(f"{base}/xmlrpc.php", timeout=TIMEOUT)
        result["xmlrpc"] = r.status_code == 200 and "XML-RPC" in r.text
        print(f"  [+] XML-RPC: {'ENABLED' if result['xmlrpc'] else 'disabled'}")
    except Exception:
        pass

    # WP version via meta generator
    try:
        r = session.get(base, timeout=TIMEOUT)
        import re
        m = re.search(r'content="WordPress ([0-9.]+)"', r.text)
        if m:
            result["wp_version"] = m.group(1)
            print(f"  [+] WP Version: {result['wp_version']}")
    except Exception:
        pass

    # Sensitive path enumeration
    print(f"\n  [*] Checking {len(SENSITIVE_PATHS)} sensitive paths...")
    for path in SENSITIVE_PATHS:
        hit = check_path(base, path, session)
        if hit:
            result["sensitive_paths"].append(hit)
            status = hit["status"]
            icon = "[!]" if status == 200 else "[~]"
            print(f"  {icon} {status} {hit['url']} ({hit['size']}B)")

    # Plugin enumeration (full mode only)
    if full:
        print(f"\n  [*] Checking {len(POPULAR_PLUGINS)} common plugins...")
        result["plugins"] = enumerate_plugins(base, POPULAR_PLUGINS, session)

    # Save
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / f"{domain}_enum.json"
    out_file.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"  [>] Saved: {out_file}")
    return result


def main():
    ap = argparse.ArgumentParser(
        description="WordPress enumeration — users, plugins, sensitive paths"
    )
    ap.add_argument("-t", "--target", help="Single target URL")
    ap.add_argument("-l", "--list",   help="File with one URL per line")
    ap.add_argument("--full", action="store_true", help="Include plugin enumeration (slower)")
    ap.add_argument("--out", default="wp_enum_results", help="Output directory")
    args = ap.parse_args()

    if not args.target and not args.list:
        ap.print_help(); sys.exit(1)

    targets = []
    if args.target:
        targets.append(args.target.rstrip("/"))
    if args.list:
        targets += [l.strip().rstrip("/") for l in Path(args.list).read_text().splitlines() if l.strip()]

    out_dir = Path(args.out)
    results = [probe(t, args.full, out_dir) for t in targets]

    # Print summary
    print(f"\n{'='*65}\nSUMMARY")
    for r in results:
        print(f"  {r['domain']}: {len(r['users'])} users | "
              f"{len(r['sensitive_paths'])} exposed paths | "
              f"xmlrpc={'YES' if r['xmlrpc'] else 'no'} | "
              f"wp={r['wp_version'] or '?'}")


if __name__ == "__main__":
    main()
