PY      ?= python3
APISEC   = $(PY) -m apisec
OPENAPI ?= openapi.yaml
BASELINE ?= web_scan_results.json
CURRENT  ?= web_scan_results.json

.PHONY: help setup lint test list dry live-% report report-bundle gui audit web-scan web-scan-% \
        openapi-import baseline-diff clean clean-logs auth-% ids check ping

help:
	@echo "apisec — make targets"
	@echo "  setup           install requirements"
	@echo "  check           validate config + python syntax"
	@echo "  lint            compile-check all modules"
	@echo "  test            run unit tests"
	@echo "  list            list registered BAC plugins"
	@echo "  auth-A          OAuth login for account A"
	@echo "  auth-B          OAuth login for account B"
	@echo "  ids             discover IDs (user/shop/listing/receipt) from token files"
	@echo "  web-scan        interactive generic web target scanner"
	@echo "  audit           provider-free web audit (TARGET=https://example.com)"
	@echo "  gui             open local browser UI for provider-free bug bounty scans"
	@echo "  web-scan-TARGET scan a generic web target (example: make web-scan-example.com)"
	@echo "  openapi-import  passive import of OPENAPI=openapi.yaml"
	@echo "  baseline-diff   compare BASELINE=old.json CURRENT=new.json"
	@echo "  dry             run ALL plugins in dry-run (default mode)"
	@echo "  live-BAC-02     run one plugin in --live (replace ID)"
	@echo "  report          render bac_results.jsonl → report.md/api_report.json/api_report.html"
	@echo "  report-bundle   render reports + private bundle under report_bundles/"
	@echo "  ping            smoke-test connectivity to the provider"
	@echo "  clean           remove logs, tokens, ids, pycache"
	@echo "  clean-logs      remove only logs and report (keep tokens)"

setup:
	$(PY) -m pip install --user -r requirements.txt

check:
	$(APISEC) config validate
	$(APISEC) scope validate
	$(PY) -c "import compileall, sys; sys.exit(0 if compileall.compile_dir('apisec', quiet=1) else 1)"

lint:
	$(PY) -c "import compileall, sys; sys.exit(0 if compileall.compile_dir('apisec', quiet=1) else 1)"

test:
	$(PY) -m unittest discover -s tests -p 'test_*.py'

list:
	$(APISEC) plugins list

auth-A:
	$(APISEC) auth login --account A

auth-B:
	$(APISEC) auth login --account B

ids:
	$(APISEC) ids discover

dry:
	$(APISEC) test run --all

# Usage: make live-BAC-02
live-%:
	$(APISEC) test run $* --live

report:
	$(APISEC) report

report-bundle:
	$(APISEC) report --bundle-dir report_bundles

web-scan:
	$(APISEC) scan

audit:
	$(APISEC) audit $(TARGET) --yes

gui:
	$(APISEC) gui

web-scan-%:
	$(APISEC) scan $* --yes

openapi-import:
	$(APISEC) openapi import $(OPENAPI)

baseline-diff:
	$(APISEC) baseline diff $(BASELINE) $(CURRENT)

ping:
	$(APISEC) provider ping

clean: clean-logs
	rm -f .tokens_*.json ids.json web_scan_results.json web_report.md web_report.html audit_results.json audit_report.md audit_report.html audit_diff.json audit_diff.md audit_bugcrowd.md audit_hackerone.md api_report.json api_report.html openapi_inventory.json openapi_inventory.md baseline_diff.json baseline_diff.md
	rm -rf report_bundles gui_runs
	find . -name __pycache__ -type d -exec rm -rf {} +

clean-logs:
	rm -f bac_results.jsonl report.md api_report.json api_report.html web_scan_results.json web_report.md web_report.html audit_results.json audit_report.md audit_report.html audit_diff.json audit_diff.md audit_bugcrowd.md audit_hackerone.md openapi_inventory.json openapi_inventory.md baseline_diff.json baseline_diff.md
