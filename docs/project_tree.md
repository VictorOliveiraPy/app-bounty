# Project Tree

Generated after the professional AppSec/API Security toolkit pass.

```text
.
├── .env.example
├── .gitignore
├── Makefile
├── README.md
├── api_report.html
├── api_report.json
├── apisec
│   ├── __init__.py
│   ├── __main__.py
│   ├── assertions.py
│   ├── auth
│   │   ├── __init__.py
│   │   ├── oauth_pkce.py
│   │   └── token_store.py
│   ├── cli.py
│   ├── config.py
│   ├── eventlog.py
│   ├── exceptions.py
│   ├── findings.py
│   ├── http_client.py
│   ├── plugins
│   │   ├── __init__.py
│   │   ├── base.py
│   │   ├── etsy
│   │   │   ├── __init__.py
│   │   │   ├── bac_01_draft_listing_cross_shop.py
│   │   │   ├── bac_02_receipt_cross_shop.py
│   │   │   ├── bac_03_patch_listing_cross_shop.py
│   │   │   ├── bac_04_favorites_cross_user.py
│   │   │   ├── bac_05_inventory_cross_shop.py
│   │   │   ├── bac_06_shop_listings_state_draft.py
│   │   │   ├── bac_07_delete_listing_cross_shop.py
│   │   │   └── bac_08_user_profile_pii_leak.py
│   │   └── registry.py
│   ├── profiles.py
│   ├── providers
│   │   ├── __init__.py
│   │   ├── base.py
│   │   ├── etsy.py
│   │   └── registry.py
│   ├── redaction.py
│   ├── reporting.py
│   ├── runner.py
│   ├── safety.py
│   ├── taxonomy.py
│   ├── terminal.py
│   └── webscan.py
├── bac_results.jsonl
├── config.yaml
├── docs
│   ├── adapting_new_target.md
│   ├── architecture.md
│   ├── generic_web_scan.md
│   ├── methodology.md
│   ├── oauth_pkce.md
│   ├── project_tree.md
│   ├── roadmap.md
│   └── severity.md
├── examples
│   ├── README.md
│   ├── api_review_plugin_skeleton.py
│   ├── graphql_plugin_skeleton.py
│   ├── new_plugin_skeleton.py
│   └── new_provider_skeleton.py
├── report.md
├── requirements.txt
├── tests
│   ├── test_assertions.py
│   ├── test_config.py
│   └── test_webscan.py
├── web_report.html
├── web_report.md
└── web_scan_results.json
```
