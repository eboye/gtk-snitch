#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fsverity.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define OBSERVER "/gtksnitch-launch-provenance"
#define RUNTIME "/run"
#define LAUNCHER "/sealed/launcher"
#define HELPER "/sealed/helper"
#define SHEBANG "/sealed/script"

static pid_t observer;
static char launcher_digest[65], helper_digest[65], other_digest[65];

static void require(int condition, const char *operation)
{
    if (condition)
        return;
    fprintf(stderr, "FAIL %s (pid %d, errno %d)\n", operation, getpid(), errno);
    if (getpid() == 1)
        reboot(RB_POWER_OFF);
    _exit(1);
}

static void measure(const char *name, char hex[65])
{
    struct {
        unsigned short algorithm, size;
        unsigned char bytes[32];
    } digest = {.size = 32};
    const struct fsverity_enable_arg options = {
        .version = 1, .hash_algorithm = FS_VERITY_HASH_ALG_SHA256, .block_size = 4096,
    };
    int fd = open(name, O_RDONLY | O_CLOEXEC);
    require(fd >= 0 && ioctl(fd, FS_IOC_ENABLE_VERITY, &options) == 0, "seal fixture image");
    require(ioctl(fd, FS_IOC_MEASURE_VERITY, &digest) == 0 &&
            digest.algorithm == FS_VERITY_HASH_ALG_SHA256 && digest.size == 32, "measure independent reference");
    for (size_t i = 0; i < sizeof(digest.bytes); i++)
        snprintf(hex + i * 2, 3, "%02x", digest.bytes[i]);
    close(fd);
}

static void wait_status(pid_t pid, int expected)
{
    int result;
    require(waitpid(pid, &result, 0) == pid && WIFEXITED(result) && WEXITSTATUS(result) == expected,
            "child returned expected status");
}

static void start_observer(void)
{
    int ready_pipe[2];
    require(pipe2(ready_pipe, O_CLOEXEC) == 0, "create observer readiness pipe");
    observer = fork();
    require(observer >= 0, "start observer");
    if (observer == 0) {
        require(dup2(ready_pipe[1], STDOUT_FILENO) == STDOUT_FILENO, "capture readiness notice");
        execl(OBSERVER, OBSERVER, "observe", RUNTIME, "1000", "/launch-provenance.bpf.o", NULL);
        require(0, "exec observer");
    }
    close(ready_pipe[1]);
    struct pollfd ready = {.fd = ready_pipe[0], .events = POLLIN};
    char message[128] = {};
    require(poll(&ready, 1, 3000) == 1 && read(ready_pipe[0], message, sizeof(message) - 1) > 0,
            "observer reached readiness");
    close(ready_pipe[0]);
    fputs(message, stdout);
}

static void verify_result(pid_t target, const char *launcher, const char *helper, uid_t uid, int expected,
                          const char *expected_output)
{
    int output[2];
    require(pipe2(output, O_CLOEXEC) == 0, "capture verifier result");
    char pid[16];
    snprintf(pid, sizeof(pid), "%d", target);
    pid_t verifier = fork();
    require(verifier >= 0, "start verifier");
    if (verifier == 0) {
        require(dup2(output[1], STDOUT_FILENO) == STDOUT_FILENO && setuid(uid) == 0,
                "prepare verifier process");
        execl(OBSERVER, OBSERVER, "verify", RUNTIME, pid, launcher, helper, NULL);
        require(0, "exec verifier");
    }
    close(output[1]);
    wait_status(verifier, expected);
    char message[160] = {};
    ssize_t count = read(output[0], message, sizeof(message) - 1);
    require(count >= 0, "read verifier output");
    close(output[0]);
    if (expected_output)
        require(!strcmp(message, expected_output), "report original creator and wait parent separately");
    if (count > 0)
        fputs(message, stdout);
}

static void verify(pid_t target, const char *launcher, const char *helper, uid_t uid, int expected)
{
    verify_result(target, launcher, helper, uid, expected, NULL);
}

struct task_state {
    pid_t pid, parent;
};

static void report_state(int channel)
{
    struct task_state state = {.pid = getpid(), .parent = getppid()};
    require(send(channel, &state, sizeof(state), 0) == sizeof(state), "publish child state");
}

static struct task_state read_state(int channel)
{
    struct pollfd ready = {.fd = channel, .events = POLLIN};
    struct task_state state;
    require(poll(&ready, 1, 3000) == 1 &&
            recv(channel, &state, sizeof(state), 0) == sizeof(state), "receive child state");
    return state;
}

static void call_helper(const char *channel, const char *mode)
{
    if (strcmp(mode, "failed-exec") == 0) {
        execl("/sealed/bad-script", "bad-script", channel, NULL);
        require(errno == ENOENT, "failed exec before the first native exec");
    }
    if (strcmp(mode, "fexecve") == 0) {
        int executable = open(HELPER, O_PATH | O_CLOEXEC);
        require(executable >= 0, "open native helper descriptor");
        char *const arguments[] = {"helper", (char *)channel, NULL};
        fexecve(executable, arguments, environ);
    } else {
        const char *image = HELPER;
        if (!strcmp(mode, "shebang"))
            image = SHEBANG;
        else if (!strcmp(mode, "unsealed-exec"))
            image = "/sealed/unsealed-helper";
        execl(image, "helper", channel, NULL);
    }
    require(0, "run fixture helper");
}

static int clone_helper(void *channel)
{
    call_helper(channel, "fork");
    return 1;
}

static void *thread_reexec(void *channel)
{
    call_helper(channel, "fork");
    return NULL;
}

static void *thread_fork(void *channel)
{
    pid_t child = fork();
    require(child >= 0, "worker creates helper");
    if (child == 0)
        call_helper(channel, "fork");
    return NULL;
}

static void run_thread(void *(*entry)(void *), const char *channel)
{
    pthread_t thread;
    require(pthread_create(&thread, NULL, entry, (void *)channel) == 0 &&
            pthread_join(thread, NULL) == 0, "run fixture worker");
}

static int run_helper(const char *channel_arg)
{
    int channel = atoi(channel_arg);
    report_state(channel);
    char command;
    while (recv(channel, &command, 1, 0) == 1) {
        switch (command) {
        case 'p':
            report_state(channel);
            break;
        case 'e':
            call_helper(channel_arg, "fork");
            break;
        case 't':
            run_thread(thread_reexec, channel_arg);
            require(0, "successful exec replaces thread group");
            break;
        case 'f':
            execl("/sealed/bad-script", "bad-script", channel_arg, NULL);
            require(errno == ENOENT, "later failed exec leaves live image in place");
            report_state(channel);
            break;
        case 'q':
            return 0;
        default:
            require(0, "valid fixture action");
        }
    }
    return 1;
}

static void command(int channel, char action)
{
    require(send(channel, &action, 1, 0) == 1, "send fixture action");
}

static int run_launcher(const char *channel, const char *mode)
{
    if (!strcmp(mode, "replace-path")) {
        int fd = atoi(channel);
        char next;
        report_state(fd);
        require(recv(fd, &next, 1, 0) == 1 && next == 'g', "wait for launcher pathname replacement");
    }
    if (strcmp(mode, "clone-parent") == 0) {
        static _Alignas(16) char stack[65536];
        require(clone(clone_helper, stack + sizeof(stack), CLONE_PARENT | SIGCHLD, (void *)channel) > 0,
                "launch with wait parent different from creator");
    } else if (strcmp(mode, "posix-spawn") == 0) {
        pid_t child;
        char *const arguments[] = {"helper", (char *)channel, NULL};
        require(posix_spawn(&child, HELPER, NULL, NULL, arguments, environ) == 0, "spawn native helper");
    } else if (strcmp(mode, "worker-fork") == 0) {
        run_thread(thread_fork, channel);
    } else {
        pid_t child = fork();
        require(child >= 0, "fork helper");
        if (child == 0)
            call_helper(channel, mode);
    }
    return 0;
}

static pid_t launch(const char *image, const char *mode, uid_t uid, int *channel)
{
    int sockets[2];
    require(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sockets) == 0, "open private fixture channel");
    pid_t launcher = fork();
    require(launcher >= 0, "start fixture launcher");
    if (launcher == 0) {
        close(sockets[0]);
        require(setgid(uid) == 0 && setuid(uid) == 0, "run under fixture desktop account");
        char argument[16];
        snprintf(argument, sizeof(argument), "%d", sockets[1]);
        if (strcmp(mode, "direct") == 0)
            call_helper(argument, "fork");
        execl(image, "launcher", argument, mode, NULL);
        require(0, "exec fixture launcher");
    }
    close(sockets[1]);
    *channel = sockets[0];
    if (!strcmp(mode, "replace-path")) {
        require(read_state(*channel).pid == launcher && rename("/sealed/replacement", image) == 0,
                "replace a running launcher's pathname with an unsealed image");
        command(*channel, 'g');
    }
    if (strcmp(mode, "direct") != 0)
        wait_status(launcher, 0);
    return launcher;
}

static void test_child(const char *image, const char *mode, uid_t uid, int expected, char followup)
{
    printf("Checking %s via %s as UID %u\n", mode, image, uid);
    int channel;
    pid_t creator = launch(image, mode, uid, &channel);
    struct task_state child = read_state(channel);
    command(channel, 'p');
    struct task_state live = read_state(channel);
    require(child.pid == live.pid && live.parent == 1, "original launcher is no longer the live parent");
    if (strcmp(mode, "direct") != 0)
        require(child.pid != creator, "helper has an independent task");
    if (expected == 0) {
        char line[160];
        pid_t wait_parent = !strcmp(mode, "clone-parent") ? 1 : creator;
        snprintf(line, sizeof(line),
                 "Verified launch for host PID %d and UID %u. Creator PID %d, wait parent at fork %d.\n",
                 child.pid, uid, creator, wait_parent);
        verify_result(child.pid, launcher_digest, helper_digest, 0, 0, line);
        verify(child.pid, other_digest, helper_digest, 0, 1);
        verify(child.pid, launcher_digest, other_digest, 0, 1);
        verify(child.pid, launcher_digest, helper_digest, 1000, 2);
    } else {
        verify(child.pid, launcher_digest, helper_digest, 0, expected);
    }
    if (followup) {
        command(channel, followup);
        require(read_state(channel).pid == child.pid, "helper still has the same PID");
        verify(child.pid, launcher_digest, helper_digest, 0, followup == 'f' ? expected : 1);
    }
    command(channel, 'q');
    wait_status(child.pid, 0);
    close(channel);
    verify(child.pid, launcher_digest, helper_digest, 0, 1);
}

static void stop_observer(void)
{
    require(kill(observer, SIGTERM) == 0, "stop observer");
    wait_status(observer, 0);
    require(access(RUNTIME "/observer.sock", F_OK) < 0 && errno == ENOENT, "remove private socket on shutdown");
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[0], "launcher") == 0)
        return run_launcher(argv[1], argv[2]);
    if (argc == 2 && strcmp(argv[0], "helper") == 0)
        return run_helper(argv[1]);
    if (argc == 3 && strcmp(argv[1], SHEBANG) == 0)
        return run_helper(argv[2]);

    setvbuf(stdout, NULL, _IONBF, 0);
    require(getpid() == 1, "run only in an offline disposable VM");
    require(mount("proc", "/proc", "proc", 0, NULL) == 0 &&
            mount("devtmpfs", "/dev", "devtmpfs", 0, NULL) == 0 &&
            mount("sysfs", "/sys", "sysfs", 0, NULL) == 0 &&
            mount("/dev/vda", "/sealed", "ext4", 0, NULL) == 0 &&
            chmod(RUNTIME, 0700) == 0, "prepare disposable guest filesystems");
    measure(LAUNCHER, launcher_digest);
    measure(HELPER, helper_digest);
    measure("/sealed/other", other_digest);
    char script_digest[65];
    measure(SHEBANG, script_digest);
    measure("/sealed/bad-script", script_digest);
    require(strcmp(launcher_digest, helper_digest) && strcmp(launcher_digest, other_digest),
            "references correspond to distinct fixture images");

    int old_channel;
    launch(LAUNCHER, "fork", 1000, &old_channel);
    struct task_state older = read_state(old_channel);
    start_observer();
    verify(older.pid, launcher_digest, helper_digest, 0, 1);
    command(old_channel, 'q');
    wait_status(older.pid, 0);
    close(old_channel);

    test_child(LAUNCHER, "fork", 1000, 0, 'e');
    test_child(LAUNCHER, "clone-parent", 1000, 0, 't');
    test_child(LAUNCHER, "worker-fork", 1000, 0, 0);
    test_child(LAUNCHER, "posix-spawn", 1000, 0, 'f');
    test_child(LAUNCHER, "fexecve", 1000, 0, 0);
    test_child(LAUNCHER, "failed-exec", 1000, 0, 0);
    test_child(LAUNCHER, "shebang", 1000, 1, 0);
    test_child(LAUNCHER, "direct", 1000, 1, 0);
    test_child("/sealed/other", "fork", 1000, 1, 0);
    test_child("/sealed/unsealed", "fork", 1000, 1, 0);
    test_child(LAUNCHER, "fork", 1001, 1, 0);
    test_child(LAUNCHER, "unsealed-exec", 1000, 1, 'e');
    test_child("/sealed/replace-me", "replace-path", 1000, 0, 0);

    int channel;
    launch(LAUNCHER, "fork", 1000, &channel);
    struct task_state child = read_state(channel);
    verify(child.pid, launcher_digest, helper_digest, 0, 0);
    stop_observer();
    verify(child.pid, launcher_digest, helper_digest, 0, 2);
    start_observer();
    verify(child.pid, launcher_digest, helper_digest, 0, 1);
    command(channel, 'q');
    wait_status(child.pid, 0);
    close(channel);
    stop_observer();
    puts("PASS isolated launch provenance suite");
    reboot(RB_POWER_OFF);
    return 0;
}
