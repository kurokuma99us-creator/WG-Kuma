/*
 * wgk-run — launch a program under a dedicated WG-Kuma Unix group so PF can
 * steer its traffic. Must be started as root; drops to the target user before exec.
 *
 * Derived from VPNonly's vpnrun.c (MIT License, Copyright (c) 2026 Kanishk Razdan).
 *
 * usage: wgk-run <user> <wgk_xxxxxxxxxxxx> <absolute-path-to-binary> [args...]
 */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <grp.h>
#include <pwd.h>
#include <ctype.h>
#include <stdlib.h>
#include <spawn.h>
#include <errno.h>

extern char **environ;
extern int responsibility_spawnattrs_setdisclaim(posix_spawnattr_t *attrs, int disclaim)
    __attribute__((weak_import));

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s <user> <group> <program> [args...]\n", argv[0]);
        return 1;
    }

    /* Strictly accept only WG-Kuma's own group naming and private GID range. */
    if (strlen(argv[2]) != 16 || strncmp(argv[2], "wgk_", 4) != 0) {
        fprintf(stderr, "refusing invalid WG-Kuma group\n");
        return 1;
    }
    for (size_t i = 4; i < 16; ++i) {
        if (!isdigit((unsigned char)argv[2][i]) &&
            !(argv[2][i] >= 'a' && argv[2][i] <= 'f')) {
            fprintf(stderr, "refusing invalid WG-Kuma group\n");
            return 1;
        }
    }

    struct group *g = getgrnam(argv[2]);
    if (!g) {
        fprintf(stderr, "group '%s' not found\n", argv[2]);
        return 1;
    }
    if (g->gr_gid < 7900 || g->gr_gid >= 8700) {
        fprintf(stderr, "refusing WG-Kuma group outside private gid range (7900-8699)\n");
        return 1;
    }

    struct passwd *p = getpwnam(argv[1]);
    if (!p) {
        fprintf(stderr, "user '%s' not found\n", argv[1]);
        return 1;
    }
    if (p->pw_uid == 0) {
        fprintf(stderr, "refusing to launch as root\n");
        return 1;
    }

    const char *shell = (p->pw_shell && p->pw_shell[0]) ? p->pw_shell : "/bin/zsh";
    if (setenv("HOME", p->pw_dir, 1) != 0 ||
        setenv("USER", p->pw_name, 1) != 0 ||
        setenv("LOGNAME", p->pw_name, 1) != 0 ||
        setenv("SHELL", shell, 1) != 0 ||
        setenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin", 1) != 0) {
        perror("setenv");
        return 1;
    }
    unsetenv("SUDO_COMMAND");
    unsetenv("SUDO_USER");
    unsetenv("SUDO_UID");
    unsetenv("SUDO_GID");

    gid_t only[1] = { g->gr_gid };
    if (setgroups(1, only) != 0) { perror("setgroups"); return 1; }
    if (setgid(g->gr_gid) != 0)  { perror("setgid");    return 1; }
    if (setuid(p->pw_uid) != 0)  { perror("setuid");    return 1; }

#ifdef _CS_DARWIN_USER_TEMP_DIR
    size_t tmp_len = confstr(_CS_DARWIN_USER_TEMP_DIR, NULL, 0);
    if (tmp_len > 1) {
        char *tmp = malloc(tmp_len);
        if (!tmp) { perror("malloc"); return 1; }
        if (confstr(_CS_DARWIN_USER_TEMP_DIR, tmp, tmp_len) == 0 ||
            setenv("TMPDIR", tmp, 1) != 0) {
            free(tmp);
            perror("TMPDIR");
            return 1;
        }
        free(tmp);
    } else {
        unsetenv("TMPDIR");
    }
#else
    unsetenv("TMPDIR");
#endif

    posix_spawnattr_t attrs;
    if (posix_spawnattr_init(&attrs) != 0) { perror("posix_spawnattr_init"); return 1; }
    if (posix_spawnattr_setflags(&attrs, POSIX_SPAWN_SETEXEC) != 0) {
        perror("posix_spawnattr_setflags");
        return 1;
    }
    if (responsibility_spawnattrs_setdisclaim != NULL) {
        responsibility_spawnattrs_setdisclaim(&attrs, 1);
    }

    int rc = posix_spawn(NULL, argv[3], NULL, &attrs, &argv[3], environ);
    fprintf(stderr, "posix_spawn: %s\n", strerror(rc));
    return 1;
}
