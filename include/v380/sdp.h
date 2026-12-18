/* SPDX-License-Identifier: GPL-2.0-only */

/* Session description of one camera stream (PLAN.md section 11.3;
 * RFC 8866): an H.264 video track with a dynamic payload type, the cached
 * SPS/PPS as sprop-parameter-sets, the track control URL, and, when the
 * stream offers audio (M5), a PCMA track behind it. */

#ifndef V380_SDP_H
#define V380_SDP_H

#include "v380/config.h"
#include "v380/frame.h"
#include "v380/rtp.h" /* V380_RTP_PT_H264 */

#include <stdbool.h>
#include <stddef.h>

/* Worst case: the fixed lines of both tracks, a 64-character camera name,
 * and a 128-byte SPS plus a 64-byte PPS in base64. */
#define V380_SDP_MAX 1024u

typedef struct {
    const char *name; /* camera name; config limits it to 64 bytes */
    v380_stream_kind quality;
    const char *address;         /* server IPv4 or IPv6 literal for o= and c= */
    const v380_h264_cache *h264; /* NULL or invalid: no sprop */
    bool audio;                  /* append the PCMA track (trackID=1) */
    bool ipv6;                   /* address is IPv6 (IN IP6) */
} v380_sdp_input;

/* Writes the NUL-terminated description into out; false when it does not
 * fit or a parameter is invalid. *out_len receives the text length. */
[[nodiscard]] bool v380_sdp_build(const v380_sdp_input *in, char *out,
                                  size_t cap, size_t *out_len);

#endif /* V380_SDP_H */
