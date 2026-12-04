// SPDX-License-Identifier: LGPL-2.1-or-later

#include <bpf/libbpf.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc != 3)
    {
        fprintf(stderr, "usage: loader OBJECT PINS\n");
        return 2;
    }
    struct bpf_object *object = bpf_object__open_file(argv[1], NULL);
    long error = libbpf_get_error(object);
    if (error || !object)
    {
        fprintf(stderr, "open object failed: %ld\n", error);
        return 1;
    }
    int result = bpf_object__load(object);
    if (!result)
    {
        result = bpf_object__pin_maps(object, argv[2]);
    }
    if (!result)
    {
        struct bpf_program *program;
        bpf_object__for_each_program(program, object)
        {
            struct bpf_link *link = bpf_program__attach(program);
            error = libbpf_get_error(link);
            if (error || !link)
            {
                fprintf(stderr, "attach %s failed: %ld\n",
                        bpf_program__name(program), error);
                result = error ? (int)error : -EINVAL;
                break;
            }
            char path[PATH_MAX];
            int length = snprintf(path, sizeof(path), "%s/%s_link",
                                  argv[2], bpf_program__name(program));
            if (length < 0 || length >= (int)sizeof(path))
            {
                result = -ENAMETOOLONG;
            }
            else
            {
                result = bpf_link__pin(link, path);
            }
            bpf_link__destroy(link);
            if (result)
            {
                break;
            }
        }
    }
    bpf_object__close(object);
    if (result)
    {
        fprintf(stderr, "load/pin failed: %d\n", result);
        return 1;
    }
    puts("LOADER_EXITED_WITH_PINS");
    return 0;
}
