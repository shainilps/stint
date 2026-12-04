// SPDX-License-Identifier: GPL-2.0-or-later OR BSD-2-Clause
#include <stdio.h>
#include <net/if.h>
#include <bpf/libbpf.h>

#define NAME "stint"
#define OBJ "./build/stint.o"
#define MAP_DIR "/sys/fs/bpf/stint_maps"
#define LINK_PIN "/sys/fs/bpf/stint_link"

int main(int argc, char **argv) {
    const char *dev = argc > 1 ? argv[1] : "lo";

    int ifindex = if_nametoindex(dev);
    if (!ifindex) {
        perror("if_nametoindex");
        return 1;
    }

    LIBBPF_OPTS(bpf_object_open_opts, opts, .pin_root_path = MAP_DIR);

    struct bpf_object *obj = bpf_object__open_file(OBJ, &opts);
    if (!obj) {
        perror("open");
        return 1;
    }

    if (bpf_object__load(obj)) {
        perror("load");
        return 1;
    }

    struct bpf_program *prog = bpf_object__find_program_by_name(obj, NAME);
    if (!prog) {
        fprintf(stderr, "no program 'check'\n");
        return 1;
    }

    struct bpf_link *link = bpf_program__attach_xdp(prog, ifindex);
    if (!link) {
        perror("attach");
        return 1;
    }

    if (bpf_link__pin(link, LINK_PIN)) {
        perror("pin");
        return 1;
    }

    printf("attached to %s, link pinned at %s\n", dev, LINK_PIN);
    return 0;
}
