PYTHON ?= .venv/bin/python

# Pass PROJECT and BACKUP through the environment, not through shell syntax.
# Recipes never interpolate user-supplied values into a shell command line.
export PROJECT
export BACKUP

.PHONY: install discover plan check apply provision verify connect backup restore remove test lint

install:
	./install.sh

discover:
	$(PYTHON) scripts/discover.py

plan:
	$(PYTHON) scripts/plan.py

check:
	$(PYTHON) scripts/platform.py check

apply:
	$(PYTHON) scripts/apply.py

provision:
	$(PYTHON) scripts/provision.py

verify:
	$(PYTHON) scripts/verify.py

connect:
	$(PYTHON) scripts/connect.py

backup:
	$(PYTHON) scripts/backup.py

restore:
	$(PYTHON) scripts/restore.py

remove:
	$(PYTHON) scripts/remove.py

test:
	$(PYTHON) -m pytest

lint:
	$(PYTHON) -m ruff check lib scripts tests
