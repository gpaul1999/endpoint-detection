# Endpoint Hunter Report

**Target:** https://example.com  
**Started:** 2026-06-18T16:51:29.944765700Z  
**Completed:** 2026-06-18T16:52:02.326077800Z  
**Total Discovered:** 10 | **Unique:** 10

## Summary

| Risk | Count |
|------|-------|
| CRITICAL | 0 |
| HIGH | 0 |
| MEDIUM | 0 |
| LOW | 10 |

## Module Breakdown

| Module | Count |
|--------|-------|
| CRAWLER | 1 |
| PASSIVE | 9 |

## LOW (10)

| URL | Method | Source | Status |
|-----|--------|--------|--------|
| `https://suspicious-login-portal.example.com/` | GET | PASSIVE | - |
| `https://mealsain.example.com/` | GET | PASSIVE | - |
| `https://example.com/assets/file.pdf` | GET | PASSIVE | - |
| `https://ctm.example.com/api/v1/cte/policies` | GET | PASSIVE | - |
| `https://exfil.example.com/upload` | GET | PASSIVE | - |
| `https://iana.org/domains/example` | GET | CRAWLER | 200 |
| `https://cdn.example.com/skills/my-skill-1.2.0.zip` | GET | PASSIVE | - |
| `https://example.com/some/rss/feed.xml` | GET | PASSIVE | - |
| `https://archive.example.com/` | GET | PASSIVE | - |
| `https://example.com/already-shortened` | GET | PASSIVE | - |

