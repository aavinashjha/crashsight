// SPDX-License-Identifier: LGPL-2.1-or-later

#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <dlfcn.h>
#include <errno.h>
#include <grp.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include "capture.h"

static volatile sig_atomic_t g_stop;
static volatile sig_atomic_t g_handled;
static pthread_barrier_t g_barrier;

static void fail(const char *operation)
{
    perror(operation);
    exit(EXIT_FAILURE);
}

static void path_join(char path[PATH_MAX], const char *directory, const char *name)
{
    int size = snprintf(path, PATH_MAX, "%s/%s", directory, name);
    if (size < 0 || size >= PATH_MAX)
    {
        errno = ENAMETOOLONG;
        fail("path");
    }
}

static void cleanup_load_pins(
    struct bpf_object *object,
    const char *pins,
    char link_paths[][PATH_MAX],
    size_t link_count)
{
    for (size_t index = 0; index < link_count; ++index)
    {
        if (unlink(link_paths[index]) && errno != ENOENT)
        {
            fprintf(stderr, "unpin link failed: %s\n", strerror(errno));
        }
    }
    int result = bpf_object__unpin_maps(object, pins);
    if (result && result != -ENOENT)
    {
        fprintf(stderr, "unpin maps failed: %d\n", result);
    }
}

static int load(const char *pins, const char *filename)
{
    struct bpf_object *object = bpf_object__open_file(filename, NULL);
    long error = libbpf_get_error(object);
    if (error || !object)
    {
        fprintf(stderr, "open BPF object failed: %ld\n", error);
        return EXIT_FAILURE;
    }
    int result = bpf_object__load(object);
    if (result)
    {
        fprintf(stderr, "BPF load failed: %d\n", result);
        bpf_object__close(object);
        return EXIT_FAILURE;
    }
    result = bpf_object__pin_maps(object, pins);
    if (result)
    {
        fprintf(stderr, "pin maps failed: %d\n", result);
        cleanup_load_pins(object, pins, NULL, 0);
        bpf_object__close(object);
        return EXIT_FAILURE;
    }
    char link_paths[2][PATH_MAX];
    size_t link_count = 0;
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
        if (link_count >= sizeof(link_paths) / sizeof(link_paths[0]))
        {
            bpf_link__destroy(link);
            result = -E2BIG;
            break;
        }
        const char *name = strcmp(bpf_program__name(program), "generation") == 0
            ? "generation_link" : "delivery_link";
        path_join(link_paths[link_count], pins, name);
        result = bpf_link__pin(link, link_paths[link_count]);
        bpf_link__destroy(link);
        if (result)
        {
            fprintf(stderr, "pin link failed: %d\n", result);
            break;
        }
        ++link_count;
    }
    if (result)
    {
        cleanup_load_pins(object, pins, link_paths, link_count);
        bpf_object__close(object);
        return EXIT_FAILURE;
    }
    bpf_object__close(object);
    puts("READY");
    return EXIT_SUCCESS;
}

static void interrupt_handler(int number)
{
    (void)number;
    g_stop = 1;
}

static void handled_signal(int number)
{
    (void)number;
    g_handled = 1;
}

static void set_handler(int number, void (*handler)(int))
{
    struct sigaction action = {};
    action.sa_handler = handler;
    if (sigemptyset(&action.sa_mask) || sigaction(number, &action, NULL))
    {
        fail("sigaction");
    }
}

static int event_callback(void *context, void *data, size_t size)
{
    (void)context;
    if (size != sizeof(struct record))
    {
        fprintf(stderr, "invalid event size: %zu\n", size);
        return -EINVAL;
    }
    if (fwrite(data, size, 1, stdout) != 1 || fflush(stdout))
    {
        return -EIO;
    }
    return 0;
}

static int listen_events(const char *pins)
{
    char path[PATH_MAX];
    path_join(path, pins, "events");
    int fd = bpf_obj_get(path);
    if (fd < 0)
    {
        fail("open ring");
    }
    struct ring_buffer *ring = ring_buffer__new(fd, event_callback, NULL, NULL);
    if (!ring)
    {
        close(fd);
        fail("create ring reader");
    }
    set_handler(SIGTERM, interrupt_handler);
    set_handler(SIGINT, interrupt_handler);
    fprintf(stderr, "READY\n");
    int result = 0;
    while (!g_stop)
    {
        result = ring_buffer__poll(ring, 100);
        if (result < 0 && result != -EINTR)
        {
            fprintf(stderr, "ring poll failed: %d\n", result);
            break;
        }
        result = 0;
    }
    ring_buffer__free(ring);
    close(fd);
    return result ? EXIT_FAILURE : EXIT_SUCCESS;
}

static void join_cgroup(const char *scope)
{
    if (strcmp(scope, "/") == 0)
    {
        return;
    }
    char path[PATH_MAX];
    path_join(path, scope, "cgroup.procs");
    FILE *file = fopen(path, "w");
    if (!file)
    {
        fail("open cgroup.procs");
    }
    int result = fprintf(file, "%d\n", getpid());
    int close_result = fclose(file);
    if (result < 0 || close_result)
    {
        fail("join cgroup");
    }
}

static void ready(void)
{
    printf("READY %d %ld\n", getpid(), syscall(SYS_gettid));
    fflush(stdout);
}

__attribute__((noinline)) static void fault(void)
{
    volatile int *address = NULL;
    *address = 42;
}

__attribute__((noinline)) static void deep_fault(int depth)
{
    volatile int remaining = depth;
    if (remaining > 0)
    {
        deep_fault(remaining - 1);
    }
    else
    {
        fault();
    }
}

static void wait_for_barrier(void)
{
    int result = pthread_barrier_wait(&g_barrier);
    if (result != 0 && result != PTHREAD_BARRIER_SERIAL_THREAD)
    {
        errno = result;
        fail("thread barrier");
    }
}

static void *waiting_thread(void *argument)
{
    (void)argument;
    wait_for_barrier();
    for (;;)
    {
        pause();
    }
    return NULL;
}

static void *crashing_thread(void *argument)
{
    (void)argument;
    ready();
    fault();
    return NULL;
}

static void discard_signal(int number)
{
    sigset_t blocked;
    if (sigemptyset(&blocked) || sigaddset(&blocked, number) ||
        sigprocmask(SIG_BLOCK, &blocked, NULL) || raise(number))
    {
        fail("stage discarded signal");
    }
    set_handler(number, SIG_IGN);
    set_handler(number, SIG_DFL);
    if (sigprocmask(SIG_UNBLOCK, &blocked, NULL))
    {
        fail("unblock discarded signal");
    }
}

static void *discarding_thread(void *argument)
{
    int number = *(int *)argument;
    discard_signal(number);
    wait_for_barrier();
    ready();
    for (;;)
    {
        pause();
    }
    return NULL;
}

static int expect_child_segv(pid_t child)
{
    int status;
    pid_t waited;
    do
    {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited != child || !WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV)
    {
        fprintf(stderr, "child did not terminate with SIGSEGV\n");
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}

static int grandchild(const char *scope)
{
    pid_t child = fork();
    if (child < 0)
    {
        fail("fork child");
    }
    if (child == 0)
    {
        pid_t grandchild_pid = fork();
        if (grandchild_pid < 0)
        {
            fail("fork grandchild");
        }
        if (grandchild_pid == 0)
        {
            char nested[PATH_MAX];
            path_join(nested, scope, "nested");
            join_cgroup(nested);
            ready();
            fault();
            _exit(EXIT_FAILURE);
        }
        _exit(expect_child_segv(grandchild_pid));
    }
    int status;
    if (waitpid(child, &status, 0) != child ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 0)
    {
        fprintf(stderr, "descendant supervisor failed\n");
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}

static int run_target(const char *scope, const char *mode, int number)
{
    join_cgroup(scope);
    if (strcmp(mode, "discarded") == 0)
    {
        discard_signal(number);
        ready();
        for (;;)
        {
            pause();
        }
    }
    if (strcmp(mode, "discarded-worker") == 0 || strcmp(mode, "discarded-cross") == 0)
    {
        sigset_t blocked;
        if (sigemptyset(&blocked) || sigaddset(&blocked, number) ||
            sigprocmask(SIG_BLOCK, &blocked, NULL))
        {
            fail("block supervisor signal");
        }
        int result = pthread_barrier_init(&g_barrier, NULL, 2);
        if (result)
        {
            errno = result;
            fail("discard barrier init");
        }
        pthread_t thread;
        result = pthread_create(&thread, NULL, discarding_thread, &number);
        if (result)
        {
            errno = result;
            fail("discard thread create");
        }
        wait_for_barrier();
        if (strcmp(mode, "discarded-cross") == 0)
        {
            result = pthread_kill(thread, number);
            if (result)
            {
                errno = result;
                fail("discard cross-thread signal");
            }
        }
        result = pthread_join(thread, NULL);
        if (result)
        {
            errno = result;
            fail("discard thread join");
        }
        return EXIT_FAILURE;
    }
    ready();
    if (strcmp(mode, "grandchild") == 0)
    {
        return grandchild(scope);
    }
    if (strcmp(mode, "exit") == 0)
    {
        return 7;
    }
    if (strcmp(mode, "pause") == 0)
    {
        for (;;)
        {
            pause();
        }
    }
    if (strcmp(mode, "worker") == 0 || strcmp(mode, "cross") == 0)
    {
        pthread_t thread;
        int result = pthread_barrier_init(&g_barrier, NULL, 2);
        if (result)
        {
            errno = result;
            fail("thread barrier init");
        }
        result = pthread_create(&thread, NULL,
            strcmp(mode, "worker") == 0 ? crashing_thread : waiting_thread, NULL);
        if (result)
        {
            errno = result;
            fail("thread create");
        }
        if (strcmp(mode, "cross") == 0)
        {
            wait_for_barrier();
            result = pthread_kill(thread, number);
            if (result)
            {
                errno = result;
                fail("pthread_kill");
            }
        }
        pthread_join(thread, NULL);
        return EXIT_FAILURE;
    }
    if (strcmp(mode, "nonroot") == 0)
    {
        if (setgroups(0, NULL) || setgid(65534) || setuid(65534) ||
            prctl(PR_SET_DUMPABLE, 0))
        {
            fail("drop test credentials");
        }
        fault();
        return EXIT_FAILURE;
    }
    if (strcmp(mode, "unresolved") == 0)
    {
        char executable[PATH_MAX];
        ssize_t size = readlink("/proc/self/exe", executable, sizeof(executable) - 1);
        if (size < 0 || size >= (ssize_t)sizeof(executable) - 1)
        {
            fail("resolve executable");
        }
        executable[size] = '\0';
        char *separator = strrchr(executable, '/');
        if (!separator)
        {
            fprintf(stderr, "executable has no parent directory\n");
            return EXIT_FAILURE;
        }
        *separator = '\0';
        char library_path[PATH_MAX];
        path_join(library_path, executable, "libunresolved.so");
        void *library = dlopen(library_path, RTLD_NOW);
        if (!library)
        {
            fprintf(stderr, "%s\n", dlerror());
            return EXIT_FAILURE;
        }
        void (*function)(void) = dlsym(library, "unresolved_fault");
        if (!function)
        {
            fprintf(stderr, "%s\n", dlerror());
            dlclose(library);
            return EXIT_FAILURE;
        }
        function();
        dlclose(library);
        return EXIT_FAILURE;
    }
    if (strcmp(mode, "deep") == 0)
    {
        deep_fault(FRAME_COUNT * 4);
        return EXIT_FAILURE;
    }
    if (strcmp(mode, "segv") == 0 ||
        strcmp(mode, "role-engine") == 0 || strcmp(mode, "role-observer") == 0)
    {
        fault();
        return EXIT_FAILURE;
    }
    if (strcmp(mode, "raise") != 0 && strcmp(mode, "handled") != 0 &&
        strcmp(mode, "ignored") != 0 && strcmp(mode, "flip") != 0 &&
        strcmp(mode, "coalesced") != 0)
    {
        fprintf(stderr, "unknown test mode: %s\n", mode);
        return EXIT_FAILURE;
    }
    if (strcmp(mode, "handled") == 0 || strcmp(mode, "ignored") == 0)
    {
        set_handler(number, strcmp(mode, "handled") == 0 ? handled_signal : SIG_IGN);
    }
    sigset_t blocked;
    int blocked_case = strcmp(mode, "flip") == 0 || strcmp(mode, "coalesced") == 0;
    if (blocked_case)
    {
        if (sigemptyset(&blocked) || sigaddset(&blocked, number) ||
            sigprocmask(SIG_BLOCK, &blocked, NULL))
        {
            fail("block signal");
        }
    }
    if (raise(number))
    {
        fail("raise");
    }
    if (blocked_case)
    {
        if (strcmp(mode, "flip") == 0)
        {
            set_handler(number, handled_signal);
        }
        else if (raise(number))
        {
            fail("raise coalesced");
        }
        if (sigprocmask(SIG_UNBLOCK, &blocked, NULL))
        {
            fail("unblock signal");
        }
    }
    if ((strcmp(mode, "handled") == 0 || strcmp(mode, "flip") == 0) && !g_handled)
    {
        fprintf(stderr, "handler was not called\n");
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}

int main(int argc, char **argv)
{
    struct rlimit core = {0, 0};
    if (setrlimit(RLIMIT_CORE, &core) || prctl(PR_SET_DUMPABLE, 0))
    {
        fail("disable test core dumps");
    }
    if (argc == 4 && strcmp(argv[1], "load") == 0)
    {
        return load(argv[2], argv[3]);
    }
    if (argc == 3 && strcmp(argv[1], "listen") == 0)
    {
        return listen_events(argv[2]);
    }
    if (argc == 5 && strcmp(argv[1], "target") == 0)
    {
        char *end;
        errno = 0;
        long number = strtol(argv[4], &end, 10);
        if (errno || *end || number <= 0 || number >= NSIG)
        {
            fprintf(stderr, "invalid signal\n");
            return EXIT_FAILURE;
        }
        return run_target(argv[2], argv[3], number);
    }
    fprintf(stderr, "usage: probe load PINS OBJECT | listen PINS | target CGROUP MODE SIGNAL\n");
    return EXIT_FAILURE;
}
