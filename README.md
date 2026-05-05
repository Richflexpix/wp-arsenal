# wp-arsenal

WordPress security testing toolkit for authorized penetration tests and bug bounty assessments.

## Tools

| Script | Purpose |
|--------|---------|
| `wp_enum.py` | User enumeration, plugin fingerprinting, sensitive path discovery |
| `wp_username_resolve.py` | REST API slug → real login via author redirect + login oracle |
| `wp_credential_spray.py` | Credential spray via xmlrpc.php / REST API / wp-login.php |
| `wp_wordlist_spray.py` | Dictionary attack using custom or rockyou wordlist |

## Quick Start

```bash
pip install requests
# Enumerate a target
python wp_enum.py -t https://target.com --full
# Resolve usernames then spray
python wp_username_resolve.py -t https://target.com --oracle --out results/
python wp_credential_spray.py -t https://target.com -u results/target_usernames.json \
      --common-passwords --company "Target Corp" --year 2025
```

## Authorization

These tools are for **authorized security assessments only**.
Always obtain written permission before testing any system you do not own.
