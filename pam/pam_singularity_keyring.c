#include <pwd.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <security/pam_modutil.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <syslog.h>
#include <unistd.h>

#include <linux/keyctl.h>

/*
 * Hands the password of a login to the keyring of the same user.
 *
 * The password waits in the user keyring of the kernel, never on a disk, for
 * the keyring service that starts with the session. The service removes it as
 * soon as it reads it; the kernel does after KEEP_SECONDS.
 */

#define STASH "singularity-keyring-password"
#define KEY_NAME "singularity-keyring:login"
#define KEEP_SECONDS 60

/* The owner may find, read and remove the key; nobody else can. */
#define OWNER_ONLY 0x3f1b0000

static void forget(pam_handle_t *pamh, void *data, int status)
{
    char *secret = data;
    (void) pamh;
    (void) status;
    if (!secret)
        return;
    explicit_bzero(secret, strlen(secret));
    free(secret);
}

int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    const void *typed = NULL;
    char *secret;
    (void) flags;
    (void) argc;
    (void) argv;
    if (pam_get_item(pamh, PAM_AUTHTOK, &typed) != PAM_SUCCESS || !typed)
        return PAM_IGNORE;
    if (!*(const char *) typed)
        return PAM_IGNORE;
    secret = strdup(typed);
    if (!secret)
        return PAM_IGNORE;
    if (pam_set_data(pamh, STASH, secret, forget) != PAM_SUCCESS)
        forget(pamh, secret, 0);
    return PAM_IGNORE;
}

int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void) pamh;
    (void) flags;
    (void) argc;
    (void) argv;
    return PAM_IGNORE;
}

static int leave_key(const struct passwd *user, const char *secret)
{
    long key;
    if (setresgid(user->pw_gid, user->pw_gid, user->pw_gid) != 0 ||
        setresuid(user->pw_uid, user->pw_uid, user->pw_uid) != 0)
        return 1;
    /* A session keyring of its own, so that nothing of the login is kept. */
    if (syscall(SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, NULL) < 0)
        return 1;
    syscall(SYS_keyctl, KEYCTL_LINK, KEY_SPEC_USER_KEYRING, KEY_SPEC_SESSION_KEYRING);
    key = syscall(SYS_add_key, "user", KEY_NAME, secret, strlen(secret), KEY_SPEC_USER_KEYRING);
    if (key < 0)
        return 1;
    if (syscall(SYS_keyctl, KEYCTL_SET_TIMEOUT, key, KEEP_SECONDS) < 0 ||
        syscall(SYS_keyctl, KEYCTL_SETPERM, key, OWNER_ONLY) < 0) {
        syscall(SYS_keyctl, KEYCTL_REVOKE, key);
        return 1;
    }
    return 0;
}

int pam_sm_open_session(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    const void *secret = NULL;
    const char *name = NULL;
    const struct passwd *user;
    int status = 0;
    pid_t child;
    (void) flags;
    (void) argc;
    (void) argv;
    if (pam_get_data(pamh, STASH, &secret) != PAM_SUCCESS || !secret)
        return PAM_IGNORE;
    if (pam_get_user(pamh, &name, NULL) != PAM_SUCCESS || !name)
        return PAM_IGNORE;
    user = pam_modutil_getpwnam(pamh, name);
    if (!user)
        return PAM_IGNORE;
    child = fork();
    if (child == 0)
        _exit(leave_key(user, secret));
    if (child < 0 || waitpid(child, &status, 0) != child || status != 0)
        pam_syslog(pamh, LOG_WARNING, "the keyring of %s stays locked", name);
    pam_set_data(pamh, STASH, NULL, NULL);
    return PAM_IGNORE;
}

int pam_sm_close_session(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void) pamh;
    (void) flags;
    (void) argc;
    (void) argv;
    return PAM_IGNORE;
}
