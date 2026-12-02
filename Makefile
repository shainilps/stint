NAME := main
PIN  := /sys/fs/bpf/$(NAME)
DEV  := lo
MAP := token_bucket


.PHONY: up down status dump trace

$(NAME).o: $(NAME).c
	clang -O2 -g -target bpf -c $< -o $@

up: $(NAME).o
	sudo bpftool prog load $(NAME).o $(PIN)
	sudo bpftool net attach xdpgeneric pinned $(PIN) dev $(DEV)

status:
	sudo bpftool net show dev $(DEV)

trace:
	sudo bpftool prog tracelog

dump:
	sudo bpftool map dump name $(MAP)

down:
	sudo bpftool net detach xdpgeneric dev $(DEV)
	sudo rm -f $(PIN)
