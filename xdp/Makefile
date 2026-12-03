NAME     := stint
BUILD    := build
BASE_PIN := /sys/fs/bpf
MAP_DIR  := $(BASE_PIN)/$(NAME)_maps
LINK_PIN := $(BASE_PIN)/$(NAME)_link
MAP      := token_bucket
DEV      := lo

.PHONY: up down status dump trace clean

$(BUILD)/$(NAME).o: $(NAME).c | $(BUILD)
	clang -O2 -g -target bpf -c $< -o $@

$(BUILD)/loader: loader.c | $(BUILD)
	clang -O2 -o $@ $< -lbpf

$(BUILD):
	mkdir -p $@

up: $(BUILD)/$(NAME).o $(BUILD)/loader
	sudo mkdir -p $(MAP_DIR)
	sudo ./$(BUILD)/loader $(DEV)

down:
	sudo rm -f $(LINK_PIN)
	sudo rm -rf $(MAP_DIR)

status:
	sudo bpftool link list

trace:
	sudo bpftool prog tracelog

dump:
	sudo bpftool map dump pinned $(MAP_DIR)/$(MAP)

clean:
	rm -rf $(BUILD)
