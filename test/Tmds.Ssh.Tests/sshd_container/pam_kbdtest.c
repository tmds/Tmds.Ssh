/*
 * pam_kbdtest: PAM module for testing keyboard-interactive SSH authentication.
 *
 * The module reads its scenario from /etc/pam_kbdtest_scenario (re-read on every
 * authentication attempt, so tests can change it while the server is running).
 *
 * Scenario lines:
 *   info:<text>                      send an informational message (a zero-prompt round)
 *   prompt:<echo>:<text>:<expected>  prompt for input; the response must match <expected>
 *   fail                             fail the authentication without prompting
 *
 * <echo> is 0 (secret) or 1 (echoed). <text> may contain control characters and
 * colons; the last ':' separates it from <expected>. An empty scenario file fails
 * the authentication. The authentication succeeds when all lines are processed.
 */

#define _GNU_SOURCE
#include <security/pam_modules.h>
#include <security/pam_ext.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SCENARIO_FILE "/etc/pam_kbdtest_scenario"

static int run_scenario(pam_handle_t *pamh)
{
    FILE *f = fopen(SCENARIO_FILE, "r");
    if (f == NULL)
    {
        return PAM_AUTH_ERR;
    }

    char line[1024];
    int result = PAM_SUCCESS;
    int lines = 0;
    while (fgets(line, sizeof(line), f) != NULL)
    {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
        {
            line[--len] = '\0';
        }
        if (len == 0)
        {
            continue;
        }
        lines++;

        if (strncmp(line, "info:", 5) == 0)
        {
            pam_info(pamh, "%s", line + 5);
        }
        else if (strncmp(line, "prompt:", 7) == 0)
        {
            char *p = line + 7;
            char *echoSep = strchr(p, ':');
            if (echoSep == NULL || echoSep != p + 1 || (*p != '0' && *p != '1'))
            {
                result = PAM_AUTH_ERR;
                break;
            }
            int echo = (*p == '1');
            char *text = echoSep + 1;
            char *lastSep = strrchr(text, ':');
            if (lastSep == NULL)
            {
                result = PAM_AUTH_ERR;
                break;
            }
            *lastSep = '\0';
            const char *expected = lastSep + 1;

            char *response = NULL;
            int style = echo ? PAM_PROMPT_ECHO_ON : PAM_PROMPT_ECHO_OFF;
            int rc = pam_prompt(pamh, style, &response, "%s", text);
            if (rc != PAM_SUCCESS)
            {
                result = rc;
                break;
            }
            if (response == NULL || strcmp(response, expected) != 0)
            {
                free(response);
                result = PAM_AUTH_ERR;
                break;
            }
            free(response);
        }
        else if (strcmp(line, "fail") == 0)
        {
            result = PAM_AUTH_ERR;
            break;
        }
        else
        {
            result = PAM_AUTH_ERR;
            break;
        }
    }
    fclose(f);
    if (lines == 0)
    {
        // An empty scenario file (or one with only blank lines) fails the authentication.
        return PAM_AUTH_ERR;
    }
    return result;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    return run_scenario(pamh);
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_acct_mgmt(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_open_session(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_close_session(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    return PAM_SUCCESS;
}
