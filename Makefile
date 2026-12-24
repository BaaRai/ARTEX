PY ?= python3
COMPOSE = docker compose -f lab/docker-compose.yml
COMPOSE_AD = docker compose -f lab/docker-compose.yml -f lab/docker-compose.ad.yml

.PHONY: test-unit lint-skills check-skills test-lab lab-up lab-down lab-e2e \
        lab-ad-up lab-ad-down lab-ad-e2e

test-unit:
	$(PY) -m pytest skills/web-content-enum/tests skills/sqli-discovery/tests skills/smb-ad-enum/tests

lint-skills:
	ruff check skills/web-content-enum skills/sqli-discovery skills/smb-ad-enum lab
	mypy --ignore-missing-imports --check-untyped-defs \
		skills/web-content-enum/scripts/enum_content.py \
		skills/sqli-discovery/scripts/validate_sqli.py \
		skills/smb-ad-enum/scripts/enum_ad.py \
		lab/wait_ready.py lab/web/app.py lab/test_lab_e2e.py lab/test_lab_ad_e2e.py

check-skills: lint-skills test-unit
	$(PY) -m py_compile \
		skills/web-content-enum/scripts/enum_content.py \
		skills/sqli-discovery/scripts/validate_sqli.py \
		skills/smb-ad-enum/scripts/enum_ad.py \
		lab/wait_ready.py lab/web/app.py lab/test_lab_e2e.py lab/test_lab_ad_e2e.py

test-lab: lab-e2e

lab-up:
	$(COMPOSE) up -d --build
	$(PY) lab/wait_ready.py

lab-down:
	$(COMPOSE) down -v --remove-orphans

lab-e2e: lab-up
	$(COMPOSE) exec -T toolbox python -m pytest -m lab /skills/lab/test_lab_e2e.py

lab-ad-up:
	$(COMPOSE_AD) up -d --build
	$(PY) lab/wait_ready.py --ad
	$(COMPOSE_AD) exec -T dc samba-tool user add svc.lab 'SvcLab#2026' --description=svc
	$(COMPOSE_AD) exec -T dc samba-tool group addmembers "Domain Admins" svc.lab
	$(COMPOSE_AD) exec -T member net ads join -U 'Administrator%LabPassw0rd!'

lab-ad-down:
	$(COMPOSE_AD) down -v --remove-orphans

lab-ad-e2e: lab-ad-up
	$(COMPOSE_AD) exec -T toolbox python -m pytest -m lab /skills/lab/test_lab_ad_e2e.py
