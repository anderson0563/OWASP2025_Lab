PYTHON ?= python3

.PHONY: up up-fixed down test test-security-lab test-security-lab-fixed clean-reports

up:
	docker compose up --build

up-fixed:
	VULNERABLE=false docker compose up --build

down:
	docker compose down

test:
	$(PYTHON) -m pytest -q

test-security-lab:
	$(PYTHON) tools/run_all.py --base-url http://localhost:8000

test-security-lab-fixed:
	$(PYTHON) tools/run_all.py --base-url http://localhost:8000

clean-reports:
	rm -f reports/*.json reports/*.html
