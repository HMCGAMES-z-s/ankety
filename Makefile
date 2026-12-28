# DEVELOPER Makefile
# @author Fred Brooker <git@gscloud.cz>

-include .env
export USER HOST DEST PORT

# color definitions
ifeq ($(NO_COLOR),1)
	B :=
	L :=
	R :=
	GREEN :=
	RED :=
	YELLOW :=
	BLUE :=
else
	B := $(shell tput bold)
	L := $(shell tput dim)
	R := $(shell tput sgr0)
	GREEN := $(shell tput setaf 2)
	RED := $(shell tput setaf 1)
	YELLOW := $(shell tput setaf 3)
	BLUE := $(shell tput setaf 4)
endif

.PHONY: all help build deploy start stop

all: help

help:
	@printf "\n${B}${GREEN}ANKETY Console${R}\n\n"
	@printf "  ${B}%-12s${R} %s\n" "build"    "build the app container locally"
	@printf "  ${B}%-12s${R} %s\n" "start"    "start container"
	@printf "  ${B}%-12s${R} %s\n" "stop"     "stop container"
	@printf "  ${B}%-12s${R} %s\n" "deploy"   "rsync files to $(USER)@$(HOST):$(DEST) and build the app container remotely"
	@printf "\n"

build:
	@mkdir -p data && chmod 777 data
	@docker compose up -d --build

start:
	@printf "${B}${GREEN}Starting server ...${R}\n\n"
	@docker compose up -d

stop:
	@printf "${B}${RED}Stopping server ...${R}\n\n"
	@docker compose down

deploy:
	@printf "${B}${GREEN}Deploying to server ...${R}\n\n"
	@rsync -ahz --progress --delay-updates \
	  .env main.go go.mod Dockerfile docker-compose.yml Makefile CHANGELOG.md hmcg_secret \
	  "$(USER)@$(HOST):$(DEST)/" | grep -E -v '/$$'
	@ssh -t -o IdentitiesOnly=yes "$(USER)@$(HOST)" "cd '$(DEST)' && make build"