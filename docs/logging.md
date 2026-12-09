# What the server logs

This page lists the lines the server writes to its log that you are most likely to see.

## Format

The server writes one JSON object per line to standard output. Each line has `time`, `level` and `msg`, plus the fields named below. You cannot change the log level or format.

## No access log

The server does not log each request. A request writes a log line only in these cases:

- the server could not read or write the entry on disk;
- a download stopped before the client received every byte;
- the server could not update its index of entries, or the size figures it reports on `/metrics`;
- an upload made the server evict entries to stay under its size cap.

These lines never carry a request body, a credential or a client address. Request counts and statuses are in the metrics ([server responses](server-responses.md) says which requests are counted).

## The startup line

Once the server is listening, it writes `fscache: starting` with these fields:

| Field | Value |
|---|---|
| `version` | The version of the binary. |
| `addr` | The address actually bound (with `:0` it shows the real port). |
| `data_dir` | The data directory. |
| `max_bytes` | `FSCACHE_MAX_BYTES` as a number (`0` means no cap). |
| `auth` | `enabled` or `disabled`. |
| `tls` | `enabled` or `disabled`. |
| `fips140` | `off`, or `off (…)` when the validated module is linked but the mode is off, or `active (…)` with a short note when FIPS 140 mode is on. |

## After an unclean shutdown

While the server runs, it keeps a marker file in the data directory, and it removes the file when it shuts down cleanly. If the server crashes or is killed, the marker stays, and the server's index of entries may no longer match the files on disk.

When the server starts and finds the marker, it repairs the index before it serves any request. This is the reconcile. The server adds files that the index is missing, corrects sizes that do not match the file, drops records whose file is gone, and deletes half-written temporary files. It runs by itself, and you do not need to do anything. On a large cache it makes startup slower.

## Other lines

| Message | Level | When | Fields |
|---|---|---|---|
| `fscache: unknown environment variable ignored` | warn | A variable starting with `FSCACHE_` that the server does not know. One line per distinct name. The value is never logged. | `name`, and `did_you_mean` when a known name is close |
| `fscache: unclean shutdown detected, reconciling stores before serving` | warn | The previous run did not shut down cleanly. | none |
| `fscache: reconciled` | info | The reconcile after an unclean shutdown is done. | `duration`, `adopted_blobs`, `dropped_records`, `removed_temp_files` |
| `cache: reconciliation complete` | info | The same reconcile, logged by the cache. | `adopted_blobs`, `dropped_records`, `removed_temp_files` |
| `fscache: shutting down` | info | The server received `SIGTERM` or `SIGINT`. | none |
| `fscache: unclean marker kept, next start reconciles` | warn | The run ended without a clean shutdown (a failed startup reconcile, a serving error or a shutdown error). The next start reconciles. | none |
| `fscache: store close failed; unclean marker kept` and `fscache: shutdown marker not cleared; next start will reconcile` | error | The server could not cleanly close the files that hold the cache entries and their index, or it could not remove the marker file. The next start reconciles. | `error` |
| `cache: evicted entries to fit size cap` | info | Entries were evicted to stay under `FSCACHE_MAX_BYTES`. | `count`, `max_bytes` |
| `server: store error` | error | A request got a 500 because the server could not read or write the entry, or its record in the index, on disk. On a `PUT`, the same line appears when the client disconnected or its upload ended early; `fscache_put_errors_total` with the reason `client_aborted` counts those. | `method`, `key`, `error` |
| `server: GET: short write to client` | warn | A GET could not be fully written to the client. | `key`, `error` |
| `store_writable: the data directory is not writable` (error) and `store_writable: the data directory is writable again` (info) | error, info | The first line: a write or free-space check on the data directory failed. The second line: the checks pass again. | `dir`, `free_bytes`, plus `error` on the first line |
| `fscache: fatal` | error | The server could not start or stopped with an error. The process exits with code 1. | `error` |

Where startup is slow after a crash, see [Kubernetes](kubernetes.md#startup-and-reconcile); for the settings that start the server, see [Docker](docker-deploy.md#configuration).
