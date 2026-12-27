.PHONY: test lint-sh bundle verify clean

test:
	cd backend && .venv/bin/python -m pytest -q

lint-sh:
	@for f in install/*.sh; do bash -n "$$f" || exit 1; done
	@echo "shell syntax OK"

bundle:
	bash install/bundle.sh

verify: lint-sh test bundle

clean:
	rm -rf dist
