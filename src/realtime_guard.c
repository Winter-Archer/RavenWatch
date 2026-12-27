#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <unistd.h>

static int is_executable_payload(int fd) {
    unsigned char hdr[4] = {0};
    ssize_t n = pread(fd, hdr, sizeof(hdr), 0);
    if (n < 2) return 0;
    if (hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F') return 1;
    if (hdr[0] == '#' && hdr[1] == '!') return 1;
    return 0;
}

int main(void) {
    int fan_fd = fanotify_init(FAN_CLOEXEC | FAN_CLASS_CONTENT | FAN_NONBLOCK, O_RDONLY | O_LARGEFILE);
    if (fan_fd < 0) {
        perror("fanotify_init");
        return 1;
    }

    const char *mount_paths[] = {"/tmp", "/dev/shm"};
    for (size_t i = 0; i < 2; i++) {
        if (fanotify_mark(fan_fd, FAN_MARK_ADD | FAN_MARK_MOUNT, FAN_OPEN_EXEC_PERM, AT_FDCWD, mount_paths[i]) < 0) {
            perror("fanotify_mark");
        }
    }

    struct pollfd pfd = {.fd = fan_fd, .events = POLLIN};
    char buf[4096];

    while (1) {
        if (poll(&pfd, 1, -1) <= 0) continue;
        ssize_t len = read(fan_fd, buf, sizeof(buf));
        if (len <= 0) continue;

        const struct fanotify_event_metadata *meta = (struct fanotify_event_metadata *)buf;
        while (FAN_EVENT_OK(meta, len)) {
            if (meta->fd >= 0) {
                struct fanotify_response resp = {.fd = meta->fd, .response = FAN_ALLOW};
                if (is_executable_payload(meta->fd)) {
                    char proc_fd[64], target_path[PATH_MAX] = {0};
                    snprintf(proc_fd, sizeof(proc_fd), "/proc/self/fd/%d", meta->fd);
                    ssize_t plen = readlink(proc_fd, target_path, sizeof(target_path) - 1);
                    if (plen > 0) {
                        target_path[plen] = '\0';
                        if (strncmp(target_path, "/tmp/", 5) == 0 ||
                            strncmp(target_path, "/dev/shm/", 9) == 0 ||
                            strncmp(target_path, "/var/tmp/", 9) == 0) {
                            fcntl(meta->fd, F_SETFD, 0);
                            char cmd[768];
                            snprintf(cmd, sizeof(cmd),
                                "/usr/bin/python3 -c 'import os, io, sys; sys.path.insert(0,\"/opt/ravenwatch\"); "
                                "from core.engine import RavenWatchEngine; from core.heuristics import analyze_payload_bytes; "
                                "e=RavenWatchEngine(); fd=int(sys.argv[1]); data=os.read(fd, 10*1024*1024); "
                                "c=e.clam.instream(io.BytesIO(data)) if e.clam_available else {}; "
                                "clam_hit=any(v[0]==\"FOUND\" for v in c.values()); "
                                "yara_hit=bool(e.rules.match(data=data)) if e.rules else False; "
                                "h=analyze_payload_bytes(data, filepath=sys.argv[2]); "
                                "heur_hit=bool(h and h.get(\"auto_quarantine\")); "
                                "sys.exit(1 if (clam_hit or yara_hit or heur_hit) else 0)' %d \"%s\"",
                                meta->fd, target_path);
                            if (system(cmd) != 0) {
                                resp.response = FAN_DENY;
                            }
                        }
                    }
                }
                if (write(fan_fd, &resp, sizeof(resp)) < 0) {
                    perror("write");
                }
                close(meta->fd);
            }
            meta = FAN_EVENT_NEXT(meta, len);
        }
    }
    return 0;
}
