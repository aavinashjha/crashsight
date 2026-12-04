// SPDX-License-Identifier: LGPL-2.1-or-later

#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define MAX_WORKERS 31
#define SETTLE_NS 100000000

static pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;
static atomic_int g_ready;
static atomic_int g_crash;
static atomic_int g_stop;
static int g_worker_crash;
static volatile sig_atomic_t g_handled;

static void fail(const char *operation)
{
    perror(operation);
    _exit(2);
}

static void announce(const char *role)
{
    char line[128];
    int length = snprintf(line, sizeof(line), "THREAD %ld %s\n",
                          syscall(SYS_gettid), role);
    if (length < 0 || length >= (int)sizeof(line) ||
        write(STDOUT_FILENO, line, (size_t)length) != length)
    {
        fail("announce");
    }
}

__attribute__((noinline)) static void crash_site(void)
{
    volatile int *address = NULL;
    *address = 1;
}

__attribute__((noinline)) static void crash_middle(void)
{
    crash_site();
}

__attribute__((noinline)) static void worker_cpu_spin(void)
{
    announce("worker_cpu_spin");
    atomic_fetch_add(&g_ready, 1);
    while (!atomic_load(&g_stop))
    {
        __asm__ volatile("" ::: "memory");
    }
}

__attribute__((noinline)) static void worker_sleep(void)
{
    announce("worker_sleep");
    atomic_fetch_add(&g_ready, 1);
    while (!atomic_load(&g_stop))
    {
        struct timespec delay = {.tv_sec = 0, .tv_nsec = SETTLE_NS};
        if (nanosleep(&delay, NULL) && errno != EINTR)
        {
            fail("nanosleep");
        }
    }
}

__attribute__((noinline)) static void worker_lock_wait(void)
{
    announce("worker_lock_wait");
    atomic_fetch_add(&g_ready, 1);
    int result = pthread_mutex_lock(&g_mutex);
    if (result)
    {
        errno = result;
        fail("worker lock");
    }
    result = pthread_mutex_unlock(&g_mutex);
    if (result)
    {
        errno = result;
        fail("worker unlock");
    }
}

static void *worker(void *argument)
{
    long index = (long)argument;
    if (index == 0 && g_worker_crash)
    {
        announce("crash_site");
        atomic_fetch_add(&g_ready, 1);
        while (!atomic_load(&g_crash))
        {
            struct timespec delay = {.tv_sec = 0, .tv_nsec = 1000000};
            if (nanosleep(&delay, NULL) && errno != EINTR)
            {
                fail("crash wait");
            }
        }
        crash_middle();
    }
    else if (index == 0)
    {
        worker_cpu_spin();
    }
    else if (index % 2)
    {
        worker_lock_wait();
    }
    else
    {
        worker_sleep();
    }
    return NULL;
}

static void handled(int signal)
{
    (void)signal;
    g_handled = 1;
}

__attribute__((noinline)) static void main_wait_for_worker(void)
{
    atomic_store(&g_crash, 1);
    for (;;)
    {
        pause();
    }
}

int main(int argc, char **argv)
{
    if (argc != 3)
    {
        fprintf(stderr, "usage: fixture main|worker|normal|handled|external WORKERS\n");
        return 2;
    }
    char *end = NULL;
    long count = strtol(argv[2], &end, 10);
    if (!end || *end || count < 1 || count > MAX_WORKERS)
    {
        fprintf(stderr, "invalid worker count\n");
        return 2;
    }
    int normal = strcmp(argv[1], "normal") == 0;
    int handler = strcmp(argv[1], "handled") == 0;
    int external = strcmp(argv[1], "external") == 0;
    g_worker_crash = strcmp(argv[1], "worker") == 0;
    if (!normal && !handler && !external && !g_worker_crash &&
        strcmp(argv[1], "main") != 0)
    {
        fprintf(stderr, "invalid mode\n");
        return 2;
    }
    struct rlimit limit = {0, 0};
    if (setrlimit(RLIMIT_CORE, &limit) || prctl(PR_SET_DUMPABLE, 0))
    {
        fail("disable own core");
    }
    printf("READY %d\n", getpid());
    fflush(stdout);
    char go;
    if (read(STDIN_FILENO, &go, 1) != 1 || go != 'G')
    {
        fprintf(stderr, "missing start gate\n");
        return 2;
    }
    if (handler)
    {
        struct sigaction action = {.sa_handler = handled};
        if (sigemptyset(&action.sa_mask) || sigaction(SIGSEGV, &action, NULL))
        {
            fail("install handler");
        }
    }
    int result = pthread_mutex_lock(&g_mutex);
    if (result)
    {
        errno = result;
        fail("main lock");
    }
    pthread_t threads[MAX_WORKERS];
    for (long i = 0; i < count; ++i)
    {
        result = pthread_create(&threads[i], NULL, worker, (void *)i);
        if (result)
        {
            errno = result;
            fail("pthread_create");
        }
    }
    while (atomic_load(&g_ready) != count)
    {
        struct timespec delay = {.tv_sec = 0, .tv_nsec = 1000000};
        if (nanosleep(&delay, NULL) && errno != EINTR)
        {
            fail("readiness wait");
        }
    }
    struct timespec settle = {.tv_sec = 0, .tv_nsec = SETTLE_NS};
    if (nanosleep(&settle, NULL))
    {
        fail("settle");
    }
    announce(g_worker_crash ? "main_wait_for_worker" : "crash_site");
    if (normal || handler)
    {
        if (handler && (raise(SIGSEGV) || !g_handled))
        {
            fail("handled signal");
        }
        atomic_store(&g_stop, 1);
        result = pthread_mutex_unlock(&g_mutex);
        if (result)
        {
            errno = result;
            fail("main unlock");
        }
        for (long i = 0; i < count; ++i)
        {
            result = pthread_join(threads[i], NULL);
            if (result)
            {
                errno = result;
                fail("pthread_join");
            }
        }
        return 0;
    }
    if (external)
    {
        puts("KILL_READY");
        fflush(stdout);
        for (;;)
        {
            pause();
        }
    }
    if (g_worker_crash)
    {
        main_wait_for_worker();
    }
    crash_middle();
    return 2;
}
