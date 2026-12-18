/* SPDX-License-Identifier: GPL-2.0-only */

/* Service entry point (PLAN.md section 13.2). Credentials are never accepted
 * on the command line; passwords come from password files only. */

#include "v380/assert.h"
#include "v380/config.h"
#include "v380/log.h"
#include "v380/loop.h"
#include "v380/service.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>

/* V380_VERSION is supplied unconditionally by the Meson build
 * (src/meson.build); there is no conditional-compilation fallback because
 * rule 8 (section 16.1) restricts directives to the reviewed allowlist. */

static const char usage_text[] =
    "usage: v380-restreamer --config <path> [options]\n"
    "\n"
    "options:\n"
    "  --config <path>      configuration file (required)\n"
    "  --log-level <level>  debug|info|warn|error (overrides config)\n"
    "  --check              validate config and password files, then exit\n"
    "  --foreground         accepted for clarity; the service always runs\n"
    "                       in the foreground\n"
    "  --version            print version and exit\n"
    "  --help               print this help and exit\n";

static void print_usage(FILE *out)
{
    if (!V380_ASSERT(out != NULL)) {
        return;
    }
    /* Diagnostics on a closed stream have no recovery path. */
    (void)fputs(usage_text, out);
}

typedef struct {
    const char *config_path;
    const char *log_level;
    bool check;
} options;

typedef enum {
    OPT_OK = 0,
    OPT_HELP,
    OPT_VERSION,
    OPT_ERROR
} opt_status;

typedef struct {
    bool matched;
    const char *inline_val; /* NULL when the value is the next argv entry */
} opt_match;

/* Matches "--name value" and "--name=value". The result is returned by value
 * so no pointer-to-pointer parameter is needed (rule 9). Anything beyond the
 * name (e.g. "--configx") does not match. */
static opt_match match_opt(const char *arg, const char *name)
{
    opt_match m = { .matched = false, .inline_val = NULL };
    if (!V380_ASSERT(arg != NULL) || !V380_ASSERT(name != NULL)) {
        return m;
    }
    size_t n = strlen(name);
    if (!V380_ASSERT(n > 0)) {
        return m;
    }
    if (strncmp(arg, name, n) != 0) {
        return m;
    }
    if (arg[n] == '=') {
        m.matched = true;
        m.inline_val = arg + n + 1;
        return m;
    }
    if (arg[n] == '\0') {
        m.matched = true;
    }
    return m;
}

/* Stores the value of one matched value option. next is the following argv
 * entry or NULL; the caller initializes *consumed to false and skips the
 * entry when it comes back true. No pointer-to-pointer parameter is used
 * (rule 9). */
static opt_status apply_value_option(options *o, bool is_config, opt_match m,
                                     const char *next, bool *consumed)
{
    if (!V380_ASSERT(o != NULL) || !V380_ASSERT(m.matched) ||
        !V380_ASSERT(consumed != NULL)) {
        return OPT_ERROR;
    }
    const char *name = is_config ? "--config" : "--log-level";
    if (is_config && (o->config_path != NULL)) {
        (void)fprintf(stderr, "duplicate %s\n", name);
        return OPT_ERROR;
    }
    if (!is_config && (o->log_level != NULL)) {
        (void)fprintf(stderr, "duplicate %s\n", name);
        return OPT_ERROR;
    }
    const char *value = m.inline_val;
    if (value == NULL) {
        value = next;
        if (value != NULL) {
            *consumed = true;
        }
    }
    if (value == NULL) {
        (void)fprintf(stderr, "missing value for %s\n", name);
        return OPT_ERROR;
    }
    if (value[0] == '\0') {
        (void)fprintf(stderr, "empty value for %s\n", name);
        return OPT_ERROR;
    }
    if (is_config) {
        o->config_path = value;
    } else {
        o->log_level = value;
    }
    return OPT_OK;
}

static opt_status parse_args(int argc, char *const argv[], options *o)
{
    if (!V380_ASSERT(argc >= 0) || !V380_ASSERT(argv != NULL) ||
        !V380_ASSERT(o != NULL)) {
        return OPT_ERROR;
    }
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!V380_ASSERT(a != NULL)) {
            return OPT_ERROR;
        }
        if (strcmp(a, "--help") == 0) {
            return OPT_HELP;
        }
        if (strcmp(a, "--version") == 0) {
            return OPT_VERSION;
        }
        if (strcmp(a, "--check") == 0) {
            o->check = true;
            continue;
        }
        if (strcmp(a, "--foreground") == 0) {
            continue; /* the service is always foreground */
        }

        /* stderr write failures have no recovery path (rule 7). */
        const char *next = ((i + 1) < argc) ? argv[i + 1] : NULL;
        bool consumed = false;
        opt_match cm = match_opt(a, "--config");
        if (cm.matched) {
            opt_status st = apply_value_option(o, true, cm, next, &consumed);
            if (st != OPT_OK) {
                return st;
            }
            i += consumed ? 1 : 0;
            continue;
        }
        opt_match lm = match_opt(a, "--log-level");
        if (lm.matched) {
            opt_status st = apply_value_option(o, false, lm, next, &consumed);
            if (st != OPT_OK) {
                return st;
            }
            i += consumed ? 1 : 0;
            continue;
        }
        (void)fprintf(stderr, "unknown option: %s\n", a);
        return OPT_ERROR;
    }
    if (o->config_path == NULL) {
        (void)fprintf(stderr, "missing --config <path>\n");
        return OPT_ERROR;
    }
    return OPT_OK;
}

static void print_summary(const v380_config *cfg)
{
    if (!V380_ASSERT(cfg != NULL) ||
        !V380_ASSERT(cfg->camera_count <= V380_CONFIG_MAX_CAMERAS)) {
        return;
    }
    /* stdout failures have no recovery path (rule 7). */
    (void)printf("config OK: %zu camera(s)\n", cfg->camera_count);
    for (size_t i = 0; i < cfg->camera_count; i++) {
        const v380_camera_config *c = &cfg->cameras[i];
        (void)printf("  camera %s: id=%u ip=%s username=%s streams=",
                     c->name, (unsigned)c->id, c->ip, c->username);
        bool first = true;
        for (int k = 0; k < (int)V380_STREAM_COUNT; k++) {
            if (c->has_stream[k]) {
                (void)printf("%s%s", first ? "" : ",",
                             v380_stream_name((v380_stream_kind)k));
                first = false;
            }
        }
        (void)printf(" mode=%s", cfg->server.always_on ? "always"
                                                       : "on_demand");
        if (c->ptz_step) {
            (void)printf(" ptz=step");
        }
        (void)printf("\n");
    }
}

/* Applies the --log-level override to a freshly loaded configuration. */
static void apply_log_override(v380_config *cfg, const char *log_level)
{
    if (!V380_ASSERT(cfg != NULL)) {
        return;
    }
    if (log_level == NULL) {
        return;
    }
    v380_log_level lvl;
    if (v380_log_parse_level(log_level, &lvl)) {
        cfg->server.log_level = lvl;
    }
}

/* SIGHUP reload: parse and validate the configuration into a spare buffer
 * first. A parse error keeps the running service untouched; a valid config
 * replaces the service in place (listeners and camera sessions restart, so
 * RTSP clients see a short interruption). Returns false when initializing
 * the new service failed and the process must exit non-zero. */
static bool reload_service(v380_loop *loop, const char *config_path,
                           const char *log_level, v380_config *cfg)
{
    if (!V380_ASSERT(loop != NULL) || !V380_ASSERT(config_path != NULL) ||
        !V380_ASSERT(cfg != NULL)) {
        return false;
    }
    v380_config next;
    char err[V380_CONFIG_ERROR_MAX];
    v380_config_err crc =
        v380_config_load(config_path, &next, err, sizeof(err));
    if (crc != V380_CONFIG_OK) {
        v380_log(V380_LOG_ERROR, "main", "reload_failed", "error=\"%s\" (%s)",
                 err, v380_config_errstr(crc));
        v380_config_zero(&next);
        return true;
    }
    apply_log_override(&next, log_level);
    v380_log(V380_LOG_INFO, "main", "reloading",
             "cameras=%zu bind=%s http_bind=%s rtsp_port=%u http_port=%u",
             next.camera_count, next.server.bind, next.server.http_bind,
             (unsigned)next.server.rtsp_port, (unsigned)next.server.http_port);
    v380_service_shutdown(false);
    v380_config_zero(cfg);
    *cfg = next;
    v380_config_zero(&next);
    v380_log_set_level(cfg->server.log_level);
    if (v380_service_init(loop, cfg) != 0) {
        v380_log(V380_LOG_ERROR, "main", "reload_init_failed", NULL);
        v380_config_zero(cfg);
        return false;
    }
    return true;
}

static int run_service(const char *config_path, const char *log_level,
                       v380_config *cfg)
{
    if (!V380_ASSERT(config_path != NULL) || !V380_ASSERT(cfg != NULL) ||
        !V380_ASSERT(cfg->camera_count <= V380_CONFIG_MAX_CAMERAS)) {
        return 1;
    }
    int log_rc = v380_log_init();
    if (log_rc != 0) {
        v380_log(V380_LOG_WARN, "main", "log_nonblocking_failed",
                 "errno=%d", -log_rc);
    }
    v380_loop *loop = v380_loop_new();
    if (loop == NULL) {
        int err = errno;
        v380_log(V380_LOG_ERROR, "main", "loop_init_failed", "errno=%d", err);
        return 1;
    }
    v380_log(V380_LOG_INFO, "main", "started",
             "version=%s bind=%s http_bind=%s rtsp_port=%u http_port=%u "
             "cameras=%zu mode=%s auth=%s",
             V380_VERSION, cfg->server.bind, cfg->server.http_bind,
             (unsigned)cfg->server.rtsp_port, (unsigned)cfg->server.http_port,
             cfg->camera_count, cfg->server.always_on ? "always" : "on_demand",
             (cfg->server.auth_password_len > 0u) ? "digest" : "off");

    if (v380_service_init(loop, cfg) != 0) {
        v380_log(V380_LOG_ERROR, "main", "service_init_failed", NULL);
        v380_loop_free(loop);
        return 1;
    }

    /* Top-level service cycle: the reactor stops on every tracked signal;
     * SIGHUP reloads config and resumes, SIGTERM/SIGINT exit cleanly. */
    int run_rc = 0;
    int signo = 0;
    bool keep_running = true;
    while (keep_running) {
        run_rc = v380_loop_run(loop);
        signo = v380_loop_last_signal(loop);
        if ((run_rc != 0) || (signo != SIGHUP)) {
            keep_running = false;
        } else if (!reload_service(loop, config_path, log_level, cfg)) {
            v380_loop_free(loop);
            return 1;
        }
    }
    v380_service_shutdown(true);
    v380_loop_free(loop);

    if (run_rc == 0) {
        v380_log(V380_LOG_INFO, "main", "stopped", "signo=%d", signo);
    } else {
        v380_log(V380_LOG_ERROR, "main", "loop_failed", "rc=%d", run_rc);
    }
    return (run_rc == 0) ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (!V380_ASSERT(argc >= 0) || !V380_ASSERT(argv != NULL)) {
        return 1;
    }
    options opts = { NULL, NULL, false };
    opt_status st = parse_args(argc, argv, &opts);
    if (st == OPT_HELP) {
        print_usage(stdout);
        return 0;
    }
    if (st == OPT_VERSION) {
        (void)printf("v380-restreamer %s\n", V380_VERSION);
        return 0;
    }
    if (st != OPT_OK) {
        print_usage(stderr);
        return 1;
    }

    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];
    v380_config_err rc = v380_config_load(opts.config_path, &cfg, err,
                                          sizeof(err));
    if (rc != V380_CONFIG_OK) {
        (void)fprintf(stderr, "config error: %s (%s)\n", err,
                      v380_config_errstr(rc));
        return 1;
    }
    if (opts.log_level != NULL) {
        v380_log_level lvl;
        if (!v380_log_parse_level(opts.log_level, &lvl)) {
            (void)fprintf(stderr, "invalid --log-level '%s'\n", opts.log_level);
            v380_config_zero(&cfg);
            return 1;
        }
        cfg.server.log_level = lvl;
    }
    v380_log_set_level(cfg.server.log_level);

    int exit_code;
    if (opts.check) {
        print_summary(&cfg);
        exit_code = 0;
    } else {
        exit_code = run_service(opts.config_path, opts.log_level, &cfg);
    }
    v380_config_zero(&cfg);
    return exit_code;
}
