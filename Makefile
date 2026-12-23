.PHONY: setup test run sync status integrity

PY := .venv/bin/python

setup:
	python3 -m venv .venv --system-site-packages
	$(PY) -c "import cryptography" 2>/dev/null || $(PY) -m pip install -r requirements.txt

test:
	./scripts/test.sh

run:
	./scripts/demo.sh

sync:
	$(PY) -m citadel sync

status:
	$(PY) -m citadel status

integrity:
	$(PY) -m citadel integrity check
