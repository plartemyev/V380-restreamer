/* SPDX-License-Identifier: GPL-2.0-only */

/* Unit tests for the strict config parser (PLAN.md section 17).
 * Scratch files are created in the test working directory only; no real
 * device data, only RFC 5737 documentation addresses and synthetic values. */

#include "test_util.h"
#include "v380/config.h"

#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CFG_PATH "v380-test-cfg.conf"
#define PW_PATH "v380-test-pw.password"

static const char full_body[] =
    "id = 12345\n"
    "ip = 192.0.2.10\n"
    "streams = sd,hd\n"
    "password_file = " PW_PATH "\n";

static int write_text(const char *path, const char *text)
{
    FILE *f = fopen(path, "we");
    if (f == NULL) {
        return -1;
    }
    size_t n = strlen(text);
    int rc = (fwrite(text, 1, n, f) == n) ? 0 : -1;
    if (fclose(f) != 0) {
        rc = -1;
    }
    return rc;
}

static int write_bytes(const char *path, const char *data, size_t n)
{
    FILE *f = fopen(path, "we");
    if (f == NULL) {
        return -1;
    }
    int rc = (fwrite(data, 1, n, f) == n) ? 0 : -1;
    if (fclose(f) != 0) {
        rc = -1;
    }
    return rc;
}

static int write_pw(const char *content, mode_t mode)
{
    /* A previous test case may have left the file read-only (0400). */
    (void)chmod(PW_PATH, 0600);
    int fd = open(PW_PATH, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        return -1;
    }
    int rc = 0;
    size_t n = strlen(content);
    if ((n > 0) && (write(fd, content, n) != (ssize_t)n)) {
        rc = -1;
    }
    if (close(fd) != 0) {
        rc = -1;
    }
    if (chmod(PW_PATH, mode) != 0) {
        rc = -1;
    }
    return rc;
}

static v380_config_err load_str(const char *text, v380_config *cfg, char *err,
                                size_t errlen)
{
    if (write_text(CFG_PATH, text) != 0) {
        return V380_CONFIG_E_OPEN;
    }
    return v380_config_load(CFG_PATH, cfg, err, errlen);
}

static v380_config_err load_cam(const char *body, v380_config *cfg, char *err,
                                size_t errlen)
{
    char text[2048];
    (void)snprintf(text, sizeof(text), "[camera c1]\n%s", body);
    return load_str(text, cfg, err, errlen);
}

static v380_config_err load_srv(const char *lines, v380_config *cfg, char *err,
                                size_t errlen)
{
    char text[1024];
    (void)snprintf(text, sizeof(text), "[server]\n%s", lines);
    return load_str(text, cfg, err, errlen);
}

static int ok_full(void)
{
    CHECK(write_pw("pw-one", 0600) == 0);
    static const char text[] =
        "[server]\n"
        "bind = 192.0.2.1\n"
        "rtsp_port = 9554\n"
        "http_port = 9080\n"
        "log_level = debug\n"
        "stream_mode = always\n"
        "\n"
        "[camera front]\n"
        "id = 12345\n"
        "ip = 192.0.2.10\n"
        "username = operator1\n"
        "streams = sd,hd\n"
        "password_file = " PW_PATH "\n";
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];
    CHECK(load_str(text, &cfg, err, sizeof(err)) == V380_CONFIG_OK);
    CHECK(strcmp(cfg.server.bind, "192.0.2.1") == 0);
    CHECK(strcmp(cfg.server.http_bind, "192.0.2.1") == 0);
    CHECK(v380_net_ip_equal(&cfg.server.http_bind_addr, &cfg.server.bind_addr));
    CHECK(cfg.server.auth_password_len == 0u);
    CHECK(cfg.server.rtsp_port == 9554);
    CHECK(cfg.server.http_port == 9080);
    CHECK(cfg.server.log_level == V380_LOG_DEBUG);
    CHECK(cfg.server.always_on);
    CHECK(cfg.camera_count == 1);
    const v380_camera_config *c = &cfg.cameras[0];
    CHECK(strcmp(c->name, "front") == 0);
    CHECK(c->id == 12345);
    CHECK(strcmp(c->ip, "192.0.2.10") == 0);
    CHECK(strcmp(c->username, "operator1") == 0);
    CHECK(c->password_len == 6);
    CHECK(strcmp(c->password, "pw-one") == 0);
    CHECK(c->has_stream[V380_STREAM_SD] && c->has_stream[V380_STREAM_HD]);
    v380_config_zero(&cfg);
    CHECK(c->password[0] == '\0'); /* zeroized with the rest */
    return 0;
}

/* stream_mode accepts on_demand and always without emitting a reserved
 * warning (implemented in M6). */
static int stream_mode_quiet(void)
{
    CHECK(write_pw("pw", 0600) == 0);
    char text[1024];
    (void)snprintf(text, sizeof(text),
                   "[server]\nstream_mode = always\n[camera front]\n%s",
                   full_body);
    FILE *sink = tmpfile();
    CHECK(sink != NULL);
    v380_log_set_sink(sink);
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];
    v380_config_err rc = load_str(text, &cfg, err, sizeof(err));
    v380_log_set_sink(NULL);
    CHECK(rc == V380_CONFIG_OK);
    CHECK(cfg.server.always_on);
    rewind(sink);
    char line[512];
    while (fgets(line, sizeof(line), sink) != NULL) {
        CHECK(strstr(line, "stream_mode_reserved") == NULL);
    }
    CHECK(fclose(sink) == 0);
    v380_config_zero(&cfg);

    (void)snprintf(text, sizeof(text),
                   "[server]\nstream_mode = on_demand\n[camera front]\n%s",
                   full_body);
    CHECK(load_str(text, &cfg, err, sizeof(err)) == V380_CONFIG_OK);
    CHECK(!cfg.server.always_on);
    v380_config_zero(&cfg);
    return 0;
}

static int ok_defaults(void)
{
    CHECK(write_pw("pw", 0400) == 0);
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];
    CHECK(load_cam(full_body, &cfg, err, sizeof(err)) == V380_CONFIG_OK);
    CHECK(strcmp(cfg.server.bind, "127.0.0.1") == 0);
    CHECK(strcmp(cfg.server.http_bind, "127.0.0.1") == 0);
    CHECK(v380_net_ip_equal(&cfg.server.http_bind_addr, &cfg.server.bind_addr));
    CHECK(cfg.server.rtsp_port == 8554);
    CHECK(cfg.server.http_port == 8080);
    CHECK(cfg.server.log_level == V380_LOG_INFO);
    CHECK(!cfg.server.always_on);
    CHECK(cfg.server.auth_user[0] == '\0');
    CHECK(cfg.server.auth_password_file[0] == '\0');
    CHECK(cfg.server.auth_password_len == 0u);
    CHECK(strcmp(cfg.cameras[0].username, "12345") == 0);
    v380_config_zero(&cfg);
    return 0;
}

/* Separate HTTP listen address and the optional Digest credential block. */
static int server_ipv6_bind(void)
{
    CHECK(write_pw("pw", 0600) == 0);
    char text[1024];
    (void)snprintf(text, sizeof(text),
                   "[server]\nbind = ::1\nhttp_bind = ::\n"
                   "[camera front]\n%s",
                   full_body);
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];
    CHECK(load_str(text, &cfg, err, sizeof(err)) == V380_CONFIG_OK);
    CHECK(strcmp(cfg.server.bind, "::1") == 0);
    CHECK(strcmp(cfg.server.http_bind, "::") == 0);
    CHECK(cfg.server.bind_addr.family == AF_INET6);
    CHECK(cfg.server.http_bind_addr.family == AF_INET6);
    CHECK(v380_net_ip_is_loopback(&cfg.server.bind_addr));
    CHECK(v380_net_ip_is_any(&cfg.server.http_bind_addr));
    CHECK(
        !v380_net_ip_equal(&cfg.server.bind_addr, &cfg.server.http_bind_addr));
    v380_config_zero(&cfg);

    (void)snprintf(text, sizeof(text),
                   "[server]\nbind = [::1]\n[camera front]\n%s", full_body);
    CHECK(load_str(text, &cfg, err, sizeof(err)) == V380_CONFIG_E_VALUE);
    CHECK(strstr(err, "IPv4 or IPv6 literal") != NULL);
    return 0;
}

static int server_http_bind_and_auth(void)
{
    CHECK(write_pw("auth-secret", 0600) == 0);
    char text[1024];
    (void)snprintf(text, sizeof(text),
                   "[server]\nbind = 192.0.2.1\nhttp_bind = 127.0.0.1\n"
                   "auth_user = operator\nauth_password_file = " PW_PATH "\n"
                   "[camera front]\n%s",
                   full_body);
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];
    CHECK(load_str(text, &cfg, err, sizeof(err)) == V380_CONFIG_OK);
    CHECK(strcmp(cfg.server.bind, "192.0.2.1") == 0);
    CHECK(strcmp(cfg.server.http_bind, "127.0.0.1") == 0);
    CHECK(
        !v380_net_ip_equal(&cfg.server.http_bind_addr, &cfg.server.bind_addr));
    CHECK(strcmp(cfg.server.auth_user, "operator") == 0);
    CHECK(strcmp(cfg.server.auth_password_file, PW_PATH) == 0);
    CHECK(cfg.server.auth_password_len == 11u);
    CHECK(strcmp(cfg.server.auth_password, "auth-secret") == 0);
    v380_config_zero(&cfg);
    CHECK(cfg.server.auth_password[0] == '\0'); /* zeroized with the config */

    /* auth_password_file alone enables auth with the default username. */
    (void)snprintf(text, sizeof(text),
                   "[server]\nauth_password_file = " PW_PATH "\n"
                   "[camera front]\n%s",
                   full_body);
    CHECK(load_str(text, &cfg, err, sizeof(err)) == V380_CONFIG_OK);
    CHECK(strcmp(cfg.server.auth_user, "v380") == 0);
    CHECK(cfg.server.auth_password_len == 11u);
    v380_config_zero(&cfg);

    /* auth_user without a password file, bad values, and duplicates fail. */
    (void)snprintf(text, sizeof(text),
                   "[server]\nauth_user = operator\n[camera front]\n%s",
                   full_body);
    CHECK(load_str(text, &cfg, err, sizeof(err)) == V380_CONFIG_E_MISSING);
    CHECK(strstr(err, "requires auth_password_file") != NULL);
    v380_config_zero(&cfg);

    (void)snprintf(text, sizeof(text),
                   "[server]\nauth_password_file = " PW_PATH
                   "\nauth_user = bad name\n[camera front]\n%s",
                   full_body);
    CHECK(load_str(text, &cfg, err, sizeof(err)) == V380_CONFIG_E_VALUE);
    v380_config_zero(&cfg);

    (void)snprintf(text, sizeof(text),
                   "[server]\nhttp_bind = 192.0.2\n[camera front]\n%s",
                   full_body);
    CHECK(load_str(text, &cfg, err, sizeof(err)) == V380_CONFIG_E_VALUE);
    CHECK(strstr(err, "http_bind must be an IPv4 or IPv6 literal") != NULL);
    v380_config_zero(&cfg);

    (void)snprintf(text, sizeof(text),
                   "[server]\nhttp_bind = 127.0.0.1\nhttp_bind = 127.0.0.2\n"
                   "[camera front]\n%s",
                   full_body);
    CHECK(load_str(text, &cfg, err, sizeof(err)) == V380_CONFIG_E_DUPLICATE);
    v380_config_zero(&cfg);
    return 0;
}

static int ok_comments_and_crlf(void)
{
    CHECK(write_pw("pw", 0600) == 0);
    static const char text[] =
        "# leading comment\r\n"
        "\r\n"
        "[server]  # section comment\r\n"
        "  bind = 192.0.2.1   # inline comment\r\n"
        "rtsp_port=9554\r\n"
        "stream_mode = always\r\n"
        "[camera front-1_x]\r\n"
        "  id = 12345\r\n"
        "ip = 192.0.2.10\r\n"
        "streams = sd\r\n"
        "password_file = " PW_PATH "\r\n";
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];
    CHECK(load_str(text, &cfg, err, sizeof(err)) == V380_CONFIG_OK);
    CHECK(cfg.server.rtsp_port == 9554);
    CHECK(cfg.server.always_on);
    CHECK(strcmp(cfg.cameras[0].name, "front-1_x") == 0);
    CHECK(cfg.camera_count == 1);
    v380_config_zero(&cfg);
    return 0;
}

static int ok_pw_variants(void)
{
    CHECK(write_pw("pw\r\n", 0600) == 0); /* CRLF terminated */
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];
    CHECK(load_cam(full_body, &cfg, err, sizeof(err)) == V380_CONFIG_OK);
    CHECK(strcmp(cfg.cameras[0].password, "pw") == 0);
    v380_config_zero(&cfg);

    CHECK(write_pw("pw", 0600) == 0); /* no trailing newline */
    CHECK(load_cam(full_body, &cfg, err, sizeof(err)) == V380_CONFIG_OK);
    CHECK(cfg.cameras[0].password_len == 2);
    v380_config_zero(&cfg);

    CHECK(write_pw("a.b-c_d1", 0600) == 0); /* punctuation kept */
    CHECK(load_cam(full_body, &cfg, err, sizeof(err)) == V380_CONFIG_OK);
    CHECK(strcmp(cfg.cameras[0].password, "a.b-c_d1") == 0);
    v380_config_zero(&cfg);
    return 0;
}

static int err_unknown_keys(void)
{
    CHECK(write_pw("pw", 0600) == 0);
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];

    char unk_srv[2048];
    (void)snprintf(unk_srv, sizeof(unk_srv), "[server]\nfrob = 1\n[camera c1]\n%s",
                   full_body);
    CHECK(load_str(unk_srv, &cfg, err, sizeof(err)) ==
          V380_CONFIG_E_UNKNOWN_KEY);
    CHECK(strstr(err, "unknown key") != NULL);
    CHECK(strstr(err, "frob") != NULL);
    CHECK(strstr(err, CFG_PATH ":2:") != NULL);
    v380_config_zero(&cfg);

    CHECK(load_cam("foo = 1\n", &cfg, err, sizeof(err)) ==
          V380_CONFIG_E_UNKNOWN_KEY);
    v380_config_zero(&cfg);
    return 0;
}

static int err_sections(void)
{
    CHECK(write_pw("pw", 0600) == 0);
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];

    CHECK(load_str("[servo]\n", &cfg, err, sizeof(err)) ==
          V380_CONFIG_E_UNKNOWN_SECTION);
    v380_config_zero(&cfg);
    CHECK(load_str("[server\n", &cfg, err, sizeof(err)) ==
          V380_CONFIG_E_SYNTAX);
    v380_config_zero(&cfg);
    CHECK(load_str("[server] junk\n", &cfg, err, sizeof(err)) ==
          V380_CONFIG_E_SYNTAX);
    v380_config_zero(&cfg);
    CHECK(load_str("[]\n", &cfg, err, sizeof(err)) == V380_CONFIG_E_SYNTAX);
    v380_config_zero(&cfg);
    CHECK(load_str("id = 1\n", &cfg, err, sizeof(err)) ==
          V380_CONFIG_E_SYNTAX); /* key outside any section */
    v380_config_zero(&cfg);
    CHECK(load_str("plainline\n", &cfg, err, sizeof(err)) ==
          V380_CONFIG_E_SYNTAX);
    v380_config_zero(&cfg);
    CHECK(load_str("[camera bad!name]\nid = 1\nip = 192.0.2.10\nstreams = sd\n"
                   "password_file = " PW_PATH "\n",
                   &cfg, err, sizeof(err)) == V380_CONFIG_E_VALUE);
    v380_config_zero(&cfg);
    return 0;
}

static int err_duplicates(void)
{
    CHECK(write_pw("pw", 0600) == 0);
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];

    CHECK(load_str("[server]\nrtsp_port = 1\nrtsp_port = 2\n", &cfg, err,
                   sizeof(err)) == V380_CONFIG_E_DUPLICATE);
    v380_config_zero(&cfg);
    char dup_srv[2048];
    (void)snprintf(dup_srv, sizeof(dup_srv), "[server]\n[camera c1]\n%s[server]\n",
                   full_body);
    CHECK(load_str(dup_srv, &cfg, err, sizeof(err)) ==
          V380_CONFIG_E_DUPLICATE);
    v380_config_zero(&cfg);
    char dup_cam[4096];
    (void)snprintf(dup_cam, sizeof(dup_cam), "[camera c1]\n%s[camera c1]\n%s",
                   full_body, full_body);
    CHECK(load_str(dup_cam, &cfg, err, sizeof(err)) ==
          V380_CONFIG_E_DUPLICATE);
    v380_config_zero(&cfg);
    static const char two_cams[] =
        "[camera c1]\nid = 12345\nip = 192.0.2.10\nstreams = sd\n"
        "password_file = " PW_PATH "\n"
        "[camera c2]\nid = 12345\nip = 192.0.2.11\nstreams = sd\n"
        "password_file = " PW_PATH "\n";
    CHECK(load_str(two_cams, &cfg, err, sizeof(err)) ==
          V380_CONFIG_E_DUPLICATE);
    v380_config_zero(&cfg);
    CHECK(load_cam("id = 1\nid = 2\nip = 192.0.2.10\nstreams = sd\n"
                   "password_file = " PW_PATH "\n",
                   &cfg, err, sizeof(err)) == V380_CONFIG_E_DUPLICATE);
    v380_config_zero(&cfg);
    return 0;
}

static int err_bad_values(void)
{
    CHECK(write_pw("pw", 0600) == 0);
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];

    static const char *const bad_ids[] = {
        "id = 0\n", "id = 4294967296\n", "id = -1\n", "id = abc\n",
        "id = 12345x\n", "id = \n"
    };
    for (size_t i = 0; i < (sizeof(bad_ids) / sizeof(bad_ids[0])); i++) {
        CHECK(load_cam(bad_ids[i], &cfg, err, sizeof(err)) ==
              V380_CONFIG_E_VALUE);
        v380_config_zero(&cfg);
    }

    static const char *const bad_ports[] = {
        "rtsp_port = 0\n", "rtsp_port = 70000\n", "rtsp_port = -1\n",
        "rtsp_port = abc\n", "http_port = 0\n"
    };
    for (size_t i = 0; i < (sizeof(bad_ports) / sizeof(bad_ports[0])); i++) {
        CHECK(load_srv(bad_ports[i], &cfg, err, sizeof(err)) ==
              V380_CONFIG_E_VALUE);
        v380_config_zero(&cfg);
    }

    static const char *const bad_binds[] = {
        "bind = 1.2.3\n", "bind = abc\n", "bind = 256.0.0.1\n",
        "bind = 192.0.2\n", "bind = \n"
    };
    for (size_t i = 0; i < (sizeof(bad_binds) / sizeof(bad_binds[0])); i++) {
        CHECK(load_srv(bad_binds[i], &cfg, err, sizeof(err)) ==
              V380_CONFIG_E_VALUE);
        v380_config_zero(&cfg);
    }

    static const char *const bad_ips[] = {
        "ip = 0.0.0.0\n", "ip = 255.255.255.255\n"
    };
    for (size_t i = 0; i < (sizeof(bad_ips) / sizeof(bad_ips[0])); i++) {
        char ip_body[256];
        (void)snprintf(ip_body, sizeof(ip_body),
                       "id = 1\n%sstreams = sd\npassword_file = " PW_PATH
                       "\n",
                       bad_ips[i]);
        CHECK(load_cam(ip_body, &cfg, err, sizeof(err)) ==
              V380_CONFIG_E_VALUE);
        CHECK(strstr(err, "unicast") != NULL);
        v380_config_zero(&cfg);
    }

    CHECK(load_srv("log_level = loud\n", &cfg, err, sizeof(err)) ==
          V380_CONFIG_E_VALUE);
    v380_config_zero(&cfg);
    CHECK(load_srv("stream_mode = sometimes\n", &cfg, err, sizeof(err)) ==
          V380_CONFIG_E_VALUE);
    v380_config_zero(&cfg);
    return 0;
}

static int err_bad_streams(void)
{
    CHECK(write_pw("pw", 0600) == 0);
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];

    static const char *const bad[] = {
        "streams = \n",      "streams = sd,4k\n", "streams = sd,\n",
        "streams = ,sd\n",   "streams = sd,,hd\n", "streams = SD\n",
    };
    for (size_t i = 0; i < (sizeof(bad) / sizeof(bad[0])); i++) {
        char body[512];
        (void)snprintf(body, sizeof(body),
                       "%sip = 192.0.2.10\npassword_file = " PW_PATH "\n",
                       bad[i]);
        CHECK(load_cam(body, &cfg, err, sizeof(err)) == V380_CONFIG_E_VALUE);
        v380_config_zero(&cfg);
    }
    CHECK(load_cam("streams = sd,sd\nip = 192.0.2.10\n"
                   "password_file = " PW_PATH "\n",
                   &cfg, err, sizeof(err)) == V380_CONFIG_E_DUPLICATE);
    v380_config_zero(&cfg);
    return 0;
}

static int err_bad_username(void)
{
    CHECK(write_pw("pw", 0600) == 0);
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];

    CHECK(load_cam("id = 1\nip = 192.0.2.10\nstreams = sd\n"
                   "password_file = " PW_PATH "\nusername = \n",
                   &cfg, err, sizeof(err)) == V380_CONFIG_E_VALUE);
    v380_config_zero(&cfg);
    CHECK(load_cam("id = 1\nip = 192.0.2.10\nstreams = sd\n"
                   "password_file = " PW_PATH "\n"
                   "username = abcdefghijklmnopqrstuvwxyz0123456\n",
                   &cfg, err, sizeof(err)) == V380_CONFIG_E_VALUE);
    v380_config_zero(&cfg);
    CHECK(load_cam("id = 1\nip = 192.0.2.10\nstreams = sd\n"
                   "password_file = " PW_PATH "\nusername = has space\n",
                   &cfg, err, sizeof(err)) == V380_CONFIG_E_VALUE);
    v380_config_zero(&cfg);
    return 0;
}

static int err_missing_fields(void)
{
    CHECK(write_pw("pw", 0600) == 0);
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];

    CHECK(load_str("[server]\n", &cfg, err, sizeof(err)) ==
          V380_CONFIG_E_MISSING); /* no camera at all */
    v380_config_zero(&cfg);
    CHECK(load_cam("ip = 192.0.2.10\nstreams = sd\n"
                   "password_file = " PW_PATH "\n",
                   &cfg, err, sizeof(err)) == V380_CONFIG_E_MISSING);
    CHECK(strstr(err, "camera 'c1': missing id") != NULL);
    v380_config_zero(&cfg);
    CHECK(load_cam("id = 1\nstreams = sd\npassword_file = " PW_PATH "\n", &cfg,
                   err, sizeof(err)) == V380_CONFIG_E_MISSING);
    v380_config_zero(&cfg);
    CHECK(load_cam("id = 1\nip = 192.0.2.10\npassword_file = " PW_PATH "\n",
                   &cfg, err, sizeof(err)) == V380_CONFIG_E_MISSING);
    v380_config_zero(&cfg);
    CHECK(load_cam("id = 1\nip = 192.0.2.10\nstreams = sd\n", &cfg, err,
                   sizeof(err)) == V380_CONFIG_E_MISSING);
    v380_config_zero(&cfg);
    return 0;
}

static int err_limit_cameras(void)
{
    CHECK(write_pw("pw", 0600) == 0);
    char text[8192];
    size_t off = 0;
    for (int i = 0; i < 17; i++) {
        off += (size_t)snprintf(text + off, sizeof(text) - off,
                                "[camera cam%02d]\nid = %d\nip = 192.0.2.%d\n"
                                "streams = sd\npassword_file = " PW_PATH "\n",
                                i, 100 + i, i + 1);
    }
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];
    CHECK(load_str(text, &cfg, err, sizeof(err)) == V380_CONFIG_E_LIMIT);
    v380_config_zero(&cfg);
    return 0;
}

static int err_oversized_input(void)
{
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];

    char long_line[1200];
    (void)memset(long_line, 'x', sizeof(long_line) - 1);
    long_line[sizeof(long_line) - 1] = '\0';
    CHECK(load_str(long_line, &cfg, err, sizeof(err)) ==
          V380_CONFIG_E_SYNTAX); /* > 1024 bytes */
    v380_config_zero(&cfg);

    CHECK(write_bytes(CFG_PATH, "id = 1\0junk\n", 12) == 0);
    CHECK(v380_config_load(CFG_PATH, &cfg, err, sizeof(err)) ==
          V380_CONFIG_E_SYNTAX); /* embedded NUL */
    v380_config_zero(&cfg);

    char many_lines[128];
    (void)memset(many_lines, '\n', sizeof(many_lines) - 1);
    many_lines[sizeof(many_lines) - 1] = '\0';
    CHECK(load_str(many_lines, &cfg, err, sizeof(err)) ==
          V380_CONFIG_E_MISSING); /* blank lines parse fine; no camera */
    v380_config_zero(&cfg);
    return 0;
}

static int err_open(void)
{
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];
    CHECK(v380_config_load("v380-test-does-not-exist.conf", &cfg, err,
                           sizeof(err)) == V380_CONFIG_E_OPEN);
    CHECK(strstr(err, "cannot open file") != NULL);
    v380_config_zero(&cfg);
    return 0;
}

static int err_password_files(void)
{
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];
    static const char body[] =
        "id = 1\nip = 192.0.2.10\nstreams = sd\npassword_file = " PW_PATH "\n";

    (void)unlink(PW_PATH); /* ensure the missing-file scenario */
    CHECK(load_cam(body, &cfg, err, sizeof(err)) == V380_CONFIG_E_PASSWORD);
    CHECK(strstr(err, "cannot open password_file") != NULL);
    v380_config_zero(&cfg);

    CHECK(write_pw("\n", 0600) == 0); /* empty password */
    CHECK(load_cam(body, &cfg, err, sizeof(err)) == V380_CONFIG_E_PASSWORD);
    v380_config_zero(&cfg);

    char pw_48[49];
    (void)memset(pw_48, 'x', 48);
    pw_48[48] = '\0';
    CHECK(write_pw(pw_48, 0600) == 0); /* boundary: exactly 48 bytes */
    CHECK(load_cam(body, &cfg, err, sizeof(err)) == V380_CONFIG_OK);
    CHECK(cfg.cameras[0].password_len == 48);
    v380_config_zero(&cfg);

    CHECK(write_pw("012345678901234567890123456789012345678901234567\n",
                   0600) == 0); /* 48 bytes plus LF */
    CHECK(load_cam(body, &cfg, err, sizeof(err)) == V380_CONFIG_OK);
    CHECK(cfg.cameras[0].password_len == 48);
    v380_config_zero(&cfg);

    char pw_49[50];
    (void)memset(pw_49, 'x', 49);
    pw_49[49] = '\0';
    CHECK(write_pw(pw_49, 0600) == 0); /* boundary: 49 bytes rejected */
    CHECK(load_cam(body, &cfg, err, sizeof(err)) == V380_CONFIG_E_PASSWORD);
    v380_config_zero(&cfg);

    CHECK(write_pw("a\nb\n", 0600) == 0); /* two lines */
    CHECK(load_cam(body, &cfg, err, sizeof(err)) == V380_CONFIG_E_PASSWORD);
    CHECK(strstr(err, "exactly one line") != NULL);
    v380_config_zero(&cfg);

    CHECK(write_pw("pw", 0644) == 0); /* too open */
    CHECK(load_cam(body, &cfg, err, sizeof(err)) == V380_CONFIG_E_PASSWORD);
    CHECK(strstr(err, "permissions too open") != NULL);
    v380_config_zero(&cfg);
    CHECK(write_pw("pw", 0640) == 0); /* group-readable */
    CHECK(load_cam(body, &cfg, err, sizeof(err)) == V380_CONFIG_E_PASSWORD);
    v380_config_zero(&cfg);

    CHECK(write_text(CFG_PATH,
                     "[camera c1]\nid = 1\nip = 192.0.2.10\nstreams = sd\n"
                     "password_file = .\n") == 0);
    CHECK(v380_config_load(CFG_PATH, &cfg, err, sizeof(err)) ==
          V380_CONFIG_E_PASSWORD); /* directory, not a regular file */
    CHECK(strstr(err, "not a regular file") != NULL);
    v380_config_zero(&cfg);
    return 0;
}

static int err_non_regular(void)
{
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];
    static const char body[] =
        "id = 1\nip = 192.0.2.10\nstreams = sd\npassword_file = " PW_PATH "\n";

    /* A FIFO must be rejected immediately, not block the validation. */
    (void)unlink(PW_PATH);
    CHECK(mkfifo(PW_PATH, 0600) == 0);
    CHECK(load_cam(body, &cfg, err, sizeof(err)) == V380_CONFIG_E_PASSWORD);
    CHECK(strstr(err, "not a regular file") != NULL);
    v380_config_zero(&cfg);
    (void)unlink(PW_PATH);

    (void)unlink(CFG_PATH);
    CHECK(mkfifo(CFG_PATH, 0600) == 0);
    CHECK(v380_config_load(CFG_PATH, &cfg, err, sizeof(err)) ==
          V380_CONFIG_E_OPEN);
    CHECK(strstr(err, "not a regular file") != NULL);
    v380_config_zero(&cfg);
    (void)unlink(CFG_PATH);
    return 0;
}

static int line_limit(void)
{
    CHECK(write_pw("pw", 0600) == 0);
    static const char head[] =
        "[camera c1]\nid = 1\nip = 192.0.2.10\nstreams = sd\n"
        "password_file = " PW_PATH "\n";
    char text[8192];
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];
    const size_t head_len = sizeof(head) - 1; /* five lines */

    /* Exactly 4096 lines: five config lines plus 4091 blank lines. */
    (void)memcpy(text, head, head_len);
    size_t off = head_len;
    for (int i = 0; i < 4091; i++) {
        text[off++] = '\n';
    }
    text[off] = '\0';
    CHECK(load_str(text, &cfg, err, sizeof(err)) == V380_CONFIG_OK);
    v380_config_zero(&cfg);

    /* 4097 lines are rejected. */
    (void)memcpy(text, head, head_len);
    off = head_len;
    for (int i = 0; i < 4092; i++) {
        text[off++] = '\n';
    }
    text[off] = '\0';
    CHECK(load_str(text, &cfg, err, sizeof(err)) == V380_CONFIG_E_LIMIT);
    CHECK(strstr(err, "too many lines") != NULL);
    v380_config_zero(&cfg);
    return 0;
}

static int camera_name_bounds(void)
{
    CHECK(write_pw("pw", 0600) == 0);
    char text[512];
    char name[66];
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];

    (void)memset(name, 'a', 64);
    name[64] = '\0';
    (void)snprintf(text, sizeof(text),
                   "[camera %s]\nid = 1\nip = 192.0.2.10\nstreams = sd\n"
                   "password_file = " PW_PATH "\n",
                   name);
    CHECK(load_str(text, &cfg, err, sizeof(err)) == V380_CONFIG_OK);
    CHECK(strlen(cfg.cameras[0].name) == 64);
    v380_config_zero(&cfg);

    name[64] = 'a';
    name[65] = '\0';
    (void)snprintf(text, sizeof(text),
                   "[camera %s]\nid = 1\nip = 192.0.2.10\nstreams = sd\n"
                   "password_file = " PW_PATH "\n",
                   name);
    CHECK(load_str(text, &cfg, err, sizeof(err)) == V380_CONFIG_E_VALUE);
    CHECK(strstr(err, "1..64") != NULL);
    v380_config_zero(&cfg);
    return 0;
}

static int err_equal_ports(void)
{
    CHECK(write_pw("pw", 0600) == 0);
    char text[1024];
    (void)snprintf(text, sizeof(text),
                   "[server]\nrtsp_port = 9000\nhttp_port = 9000\n"
                   "[camera c1]\nid = 1\nip = 192.0.2.10\nstreams = sd\n"
                   "password_file = " PW_PATH "\n");
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];
    CHECK(load_str(text, &cfg, err, sizeof(err)) == V380_CONFIG_E_VALUE);
    CHECK(strstr(err, "must differ") != NULL);
    v380_config_zero(&cfg);
    return 0;
}

static int error_names(void)
{
    char seen[16][64];
    for (int i = 0; i <= (int)V380_CONFIG_E_PASSWORD; i++) {
        const char *name =
            v380_config_errstr((v380_config_err)i); /* enum is sequential */
        CHECK((name != NULL) && (name[0] != '\0'));
        for (int j = 0; j < i; j++) {
            CHECK(strcmp(name, seen[j]) != 0);
        }
        CHECK(strlen(name) < sizeof(seen[0]));
        (void)snprintf(seen[i], sizeof(seen[i]), "%s", name);
    }
    CHECK(strcmp(v380_stream_name(V380_STREAM_SD), "sd") == 0);
    CHECK(strcmp(v380_stream_name(V380_STREAM_HD), "hd") == 0);
    return 0;
}

static int camera_port(void)
{
    CHECK(write_pw("pw-port", 0600) == 0);
    /* Default: no port key configured. */
    static const char def_text[] =
        "[camera c1]\n"
        "id = 1\nip = 192.0.2.10\nstreams = sd\npassword_file = " PW_PATH "\n";
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];
    CHECK(load_str(def_text, &cfg, err, sizeof(err)) == V380_CONFIG_OK);
    CHECK(cfg.cameras[0].port == V380_CONFIG_CAMERA_PORT_DEFAULT);

    /* Explicit values are accepted. */
    static const char exp_text[] =
        "[camera c1]\n"
        "id = 1\nip = 192.0.2.10\nport = 18480\nstreams = sd\n"
        "password_file = " PW_PATH "\n";
    CHECK(load_str(exp_text, &cfg, err, sizeof(err)) == V380_CONFIG_OK);
    CHECK(cfg.cameras[0].port == 18480);

    /* Out-of-range and non-decimal values are rejected. */
    static const char *const bad[] = {
        "port = 0\n", "port = 65536\n", "port = 8800x\n", "port = -1\n",
        "port = \n", "port = 0x88\n",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char body[256];
        (void)snprintf(body, sizeof(body),
                       "id = 1\nip = 192.0.2.10\n%sstreams = sd\n"
                       "password_file = " PW_PATH "\n",
                       bad[i]);
        CHECK(load_cam(body, &cfg, err, sizeof(err)) != V380_CONFIG_OK);
    }

    /* Duplicate port key is rejected. */
    static const char dup_text[] =
        "[camera c1]\n"
        "id = 1\nip = 192.0.2.10\nport = 8800\nport = 8801\nstreams = sd\n"
        "password_file = " PW_PATH "\n";
    CHECK(load_str(dup_text, &cfg, err, sizeof(err)) ==
          V380_CONFIG_E_DUPLICATE);
    return 0;
}

static int camera_audio(void)
{
    CHECK(write_pw("pw-audio", 0600) == 0);
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];

    /* Default is audio = on. */
    CHECK(load_cam(full_body, &cfg, err, sizeof(err)) == V380_CONFIG_OK);
    CHECK(cfg.cameras[0].audio);
    v380_config_zero(&cfg);

    /* Explicit on and off are accepted. */
    char body[512];
    (void)snprintf(body, sizeof(body), "%saudio = off\n", full_body);
    CHECK(load_cam(body, &cfg, err, sizeof(err)) == V380_CONFIG_OK);
    CHECK(!cfg.cameras[0].audio);
    v380_config_zero(&cfg);

    (void)snprintf(body, sizeof(body), "%saudio = on\n", full_body);
    CHECK(load_cam(body, &cfg, err, sizeof(err)) == V380_CONFIG_OK);
    CHECK(cfg.cameras[0].audio);
    v380_config_zero(&cfg);

    /* Invalid values and duplicates are rejected. */
    static const char *const bad[] = {
        "audio = yes\n", "audio = true\n", "audio = 1\n", "audio = ON\n",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        (void)snprintf(body, sizeof(body), "%s%s", full_body, bad[i]);
        CHECK(load_cam(body, &cfg, err, sizeof(err)) == V380_CONFIG_E_VALUE);
        CHECK(strstr(err, "audio must be on|off") != NULL);
        v380_config_zero(&cfg);
    }
    (void)snprintf(body, sizeof(body), "%saudio = \n", full_body);
    CHECK(load_cam(body, &cfg, err, sizeof(err)) == V380_CONFIG_E_VALUE);
    v380_config_zero(&cfg);

    (void)snprintf(body, sizeof(body), "%saudio = on\naudio = off\n", full_body);
    CHECK(load_cam(body, &cfg, err, sizeof(err)) == V380_CONFIG_E_DUPLICATE);
    v380_config_zero(&cfg);
    return 0;
}

/* ptz_step is off by default and takes on|off only; the error message names
 * the key, and a second occurrence is a duplicate. */
static int camera_ptz_step(void)
{
    CHECK(write_pw("pw-step", 0600) == 0);
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];

    CHECK(load_cam(full_body, &cfg, err, sizeof(err)) == V380_CONFIG_OK);
    CHECK(!cfg.cameras[0].ptz_step);
    v380_config_zero(&cfg);

    char body[512];
    (void)snprintf(body, sizeof(body), "%sptz_step = on\n", full_body);
    CHECK(load_cam(body, &cfg, err, sizeof(err)) == V380_CONFIG_OK);
    CHECK(cfg.cameras[0].ptz_step);
    v380_config_zero(&cfg);

    (void)snprintf(body, sizeof(body), "%sptz_step = off\n", full_body);
    CHECK(load_cam(body, &cfg, err, sizeof(err)) == V380_CONFIG_OK);
    CHECK(!cfg.cameras[0].ptz_step);
    v380_config_zero(&cfg);

    static const char *const bad[] = {
        "ptz_step = yes\n", "ptz_step = 1\n", "ptz_step = ON\n",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        (void)snprintf(body, sizeof(body), "%s%s", full_body, bad[i]);
        CHECK(load_cam(body, &cfg, err, sizeof(err)) == V380_CONFIG_E_VALUE);
        CHECK(strstr(err, "ptz_step must be on|off") != NULL);
        v380_config_zero(&cfg);
    }
    (void)snprintf(body, sizeof(body), "%sptz_step = \n", full_body);
    CHECK(load_cam(body, &cfg, err, sizeof(err)) == V380_CONFIG_E_VALUE);
    v380_config_zero(&cfg);

    (void)snprintf(body, sizeof(body), "%sptz_step = on\nptz_step = off\n",
                   full_body);
    CHECK(load_cam(body, &cfg, err, sizeof(err)) == V380_CONFIG_E_DUPLICATE);
    v380_config_zero(&cfg);
    return 0;
}

static int parse_mem_api(void)
{
    static const char text[] =
        "[server]\n"
        "bind = 127.0.0.1\n"
        "rtsp_port = 9554\n"
        "http_port = 9080\n"
        "[camera front]\n"
        "id = 42\n"
        "ip = 192.0.2.10\n"
        "streams = sd\n"
        "password_file = /nonexistent/unused-in-mem-mode.password\n";
    v380_config cfg;
    char err[V380_CONFIG_ERROR_MAX];
    CHECK(v380_config_parse_mem(text, strlen(text), "mem-pw\r\n", 8u, &cfg,
                                err, sizeof(err)) == V380_CONFIG_OK);
    CHECK(cfg.camera_count == 1u);
    CHECK(strcmp(cfg.cameras[0].password, "mem-pw") == 0);
    v380_config_zero(&cfg);

    /* Rejects empty password and NUL byte in config buffer. */
    CHECK(v380_config_parse_mem(text, strlen(text), "\n", 1u, &cfg, err,
                                sizeof(err)) == V380_CONFIG_E_PASSWORD);
    static const char nul_cfg[] = "[server]\n\0bind = 127.0.0.1\n";
    CHECK(v380_config_parse_mem(nul_cfg, sizeof(nul_cfg) - 1u, "pw\n", 3u,
                                &cfg, err, sizeof(err)) ==
          V380_CONFIG_E_SYNTAX);
    return 0;
}

int main(void)
{
    RUN(ok_full);
    RUN(stream_mode_quiet);
    RUN(ok_defaults);
    RUN(server_http_bind_and_auth);
    RUN(server_ipv6_bind);
    RUN(ok_comments_and_crlf);
    RUN(ok_pw_variants);
    RUN(err_unknown_keys);
    RUN(err_sections);
    RUN(err_duplicates);
    RUN(err_bad_values);
    RUN(err_bad_streams);
    RUN(err_bad_username);
    RUN(err_missing_fields);
    RUN(err_limit_cameras);
    RUN(err_oversized_input);
    RUN(err_open);
    RUN(err_password_files);
    RUN(err_non_regular);
    RUN(line_limit);
    RUN(camera_name_bounds);
    RUN(err_equal_ports);
    RUN(camera_port);
    RUN(camera_audio);
    RUN(camera_ptz_step);
    RUN(parse_mem_api);
    RUN(error_names);
    (void)unlink(CFG_PATH);
    (void)unlink(PW_PATH);
    return test_report();
}
