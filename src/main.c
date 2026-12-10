/* SPDX-License-Identifier: GPL-2.0-only */

/* Service entry point (PLAN.md section 13.2). Credentials are never accepted
 * on the command line; passwords come from password files only. */

#include "v380/assert.h"
#include "v380/config.h"
#include "v380/log.h"
#include "v380/loop.h"

#include <stdio.h>
#include <string.h>

#ifndef V380_VERSION
#define V380_VERSION "unknown"
#endif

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

/* Matches "--name value" and "--name=value"; returns the inline part or
 * NULL. Anything beyond the name (e.g. "--configx") does not match. */
static bool match_opt(const char *arg, const char *name, const char **inline_val)
{
    size_t n = strlen(name);
    if (strncmp(arg, name, n) != 0) {
        return false;
    }
    if (arg[n] == '=') {
        *inline_val = arg + n + 1;
        return true;
    }
    if (arg[n] == '\0') {
        *inline_val = NULL;
        return true;
    }
    return false;
}

static opt_status parse_args(int argc, char **argv, options *o)
{
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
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
        const char *iv = NULL;
        if (match_opt(a, "--config", &iv) || match_opt(a, "--log-level", &iv)) {
            bool is_config = (strncmp(a, "--config", 8) == 0);
            const char **slot = is_config ? &o->config_path : &o->log_level;
            if (iv != NULL) {
                *slot = iv;
            } else if ((i + 1) < argc) {
                i++;
                *slot = argv[i];
            } else {
                fprintf(stderr, "missing value for %s\n",
                        is_config ? "--config" : "--log-level");
                return OPT_ERROR;
            }
            continue;
        }
        fprintf(stderr, "unknown option: %s\n", a);
        return OPT_ERROR;
    }
    if (o->config_path == NULL) {
        fprintf(stderr, "missing --config <path>\n");
        return OPT_ERROR;
    }
    return OPT_OK;
}

static void print_summary(const v380_config *cfg)
{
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
        (void)printf(" mode=%s\n", cfg->server.always_on ? "always"
                                                         : "on_demand");
    }
}

static int run_service(const v380_config *cfg)
{
    /* M0 reactor: runs until SIGTERM/SIGINT/SIGHUP; M1 adds camera sessions. */
    v380_loop *loop = v380_loop_new();
    if (!V380_ASSERT(loop != NULL)) {
        v380_log(V380_LOG_ERROR, "main", "loop_init_failed", NULL);
        return 1;
    }
    v380_log(V380_LOG_INFO, "main", "started",
             "version=%s bind=%s rtsp_port=%u http_port=%u cameras=%zu "
             "mode=%s",
             V380_VERSION, cfg->server.bind, (unsigned)cfg->server.rtsp_port,
             (unsigned)cfg->server.http_port, cfg->camera_count,
             cfg->server.always_on ? "always" : "on_demand");

    int run_rc = v380_loop_run(loop);
    int signo = v380_loop_last_signal(loop);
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
        fprintf(stderr, "config error: %s (%s)\n", err,
                v380_config_errstr(rc));
        return 1;
    }
    if (opts.log_level != NULL) {
        v380_log_level lvl;
        if (!v380_log_parse_level(opts.log_level, &lvl)) {
            fprintf(stderr, "invalid --log-level '%s'\n", opts.log_level);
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
        exit_code = run_service(&cfg);
    }
    v380_config_zero(&cfg);
    return exit_code;
}
