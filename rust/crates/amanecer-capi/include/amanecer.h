/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef AMANECER_H
#define AMANECER_H

#ifdef __cplusplus
extern "C" {
#endif

/* Request is a NUL-terminated UTF-8 JSON object with op and params.
 * File-producing operations require a case directory in the top-level case
 * field or AMANECER_CASE and use the native case approval and step log.
 * Response is allocated by amanecer and must be released with amanecer_free.
 * The return value matches exit_code in the response. */
int amanecer_call(const char *request, char **response);

/* A null response is allowed. Release each owned response at most once. */
void amanecer_free(char *response);

/* Static, NUL-terminated library version. */
const char *amanecer_version(void);

#ifdef __cplusplus
}
#endif

#endif
