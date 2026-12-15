.PHONY: install run passive providers version help

# Usage:
#   make install
#   make run TARGET=https://example.com
#   make passive TARGET=https://example.com
TARGET ?= https://example.com

help:
	@echo "make install                  Install OriginIP (adds the 'originip' command)"
	@echo "make run TARGET=<url>         Discovery + validation only with --authorized/--allow-ip (see README)"
	@echo "make passive TARGET=<url>     Passive discovery only (no connections to candidates)"
	@echo "make providers                List providers and API-key status"
	@echo "make version                  Show version"

install:
	python3 -m pip install .

run:
	originip scan -u $(TARGET)

passive:
	originip passive -u $(TARGET)

providers:
	originip providers

version:
	originip version
