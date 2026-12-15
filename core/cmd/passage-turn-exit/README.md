# passage-turn-exit

UDP exit for the relay routes `turn-v1` and `turn-v2`. It checks every packet
against the route key before it creates any state, then opens the streams the
client asks for through the destination policy (`allowed`).

```
passage-turn-exit -config /path/to/exit.json [-listen 0.0.0.0:34780]
```

`turn-v1` and `turn-v2` share the listener, the key and the policy. A `turn-v2`
client reaches the exit from several relay source addresses at once and the
exit sends the answers back to those addresses, so a session is a set of
addresses, not one.

## Configuration

A private JSON file; unknown keys are refused.

| Key | Default | Meaning |
| --- | --- | --- |
| `key` | required | Route key, base64, 32 bytes. |
| `allowed` | required | Destination rules (`internal/exitpolicy`), the same for both wires. |
| `v2_listen` | empty | A second UDP address that serves `turn-v2` only (`turn-v1` packets on it are dropped). The main listener keeps serving `turn-v2` as well, so this adds a port; it does not move the route. Empty: no second address. |
| `v2_max_sessions` | 128 | `turn-v2` sessions at once (`turn-v1` has its own cap of 128). |
| `v2_max_paths_session` | 48 | Source addresses of one session. |
| `v2_max_paths` | 1024 | Source addresses over all sessions. |
| `v2_max_path_kb` | 2048 | The largest pace per path a client may ask for, in KB/s. A client announces the pace its provider allows; the exit sends down each path at that pace, clamped to this. |
| `v2_session_kb` | 4096 | Traffic of one session in each direction, KB/s. |
| `v2_egress_kb` | 0 | All `turn-v2` sessions together, KB/s; 0 is no cap. |
| `v2_report_sec` | 0 | Print one status line to standard error every this many seconds: live sessions and paths, sessions started, the most paths one session held, and the share of session time spent with 1-2, 3-4, 5-8 and 9+ paths. Counts only; 0 prints nothing. |

Limits are per session or global, never per source address: every client
arrives from relay addresses shared with other users.

One client with 8 paths at 200 KB/s is 1.6 MB/s, so size `v2_session_kb` and
`v2_egress_kb` to the host's bandwidth. The exit reads many small packets: raise
`net.core.rmem_max` and `net.core.wmem_max` (the exit asks for 4 MB buffers).

## Inventory

A deployment that runs `turn-v2` lists its address in the private inventory
next to the `turn-v1` one (`v2_listen` if it differs from `-listen`), with the
bandwidth budget the limits above were set from. Nothing here deploys anything.
