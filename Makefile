.PHONY: test lint-sh lint-i18n bundle verify clean

test:
	cd backend && .venv/bin/python -m pytest -q

lint-sh:
	@for f in install/*.sh; do bash -n "$$f" || exit 1; done
	@echo "shell syntax OK"

lint-i18n:
	cd frontend && node scripts/check-i18n.mjs

bundle:
	bash install/bundle.sh

verify: lint-sh lint-i18n test bundle

clean:
	rm -rf dist
