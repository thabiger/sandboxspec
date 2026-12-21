PYTHON ?= .venv/bin/python
export PYTHONPATH := src

# Pass PROJECT and BACKUP through the environment, not through shell syntax.
# Recipes never interpolate user-supplied values into a shell command line.
export PROJECT
export BACKUP

.PHONY: install discover plan check host-check apply provision verify connect backup restore remove test lint

install:
	./install.sh

discover:
	$(PYTHON) -m sandboxspec discover

plan:
	$(PYTHON) -m sandboxspec plan

check:
	./check.sh

host-check:
	$(PYTHON) -m sandboxspec host check

apply:
	$(PYTHON) -m sandboxspec apply

provision:
	$(PYTHON) -m sandboxspec provision

verify:
	$(PYTHON) -m sandboxspec verify

connect:
	$(PYTHON) -m sandboxspec connect

backup:
	$(PYTHON) -m sandboxspec backup

restore:
	$(PYTHON) -m sandboxspec restore

remove:
	$(PYTHON) -m sandboxspec remove

test:
	$(PYTHON) -m pytest

lint:
	$(PYTHON) -m ruff check src tests
