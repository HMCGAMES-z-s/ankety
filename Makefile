.PHONY: all build clean

all: build

build:
	@mkdir -p data && chmod 777 data
	@docker compose up -d --build

clean:
	@docker compose down
	@rm -rf data
