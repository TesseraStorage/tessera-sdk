# Benchmark example

`benchmark` uploads and downloads through the SDK. `benchmark download` reads an object that already exists. Both commands can write a shard-failure report with `--shard-failures-report`.

The report is a measurement. It does not upload, pin, or change funding. Cost caps, including how large an object is read and how account 605 is funded, are enforced by the wrapper that launches the probe, not by this example.

## Shard-failure report (`schema_version` 2)

The file is JSON. `schema_version` is `2`. A report without that field is an older shape that counted every failed read as one kind of refusal. New fields were added beside the original keys. The original key names are unchanged.

`valid` is true only when every check below passes. `exit_code` is `0` when `valid` is true and `1` otherwise. When `--shard-failures-report` is set, the process exits with `exit_code`. The file is still written when the download stops early.

`invalid_reasons` lists why `valid` is false. More than one reason can be set.

| Reason | Meaning |
|---|---|
| `aborted` | The download returned an error. |
| `incomplete` | The download did not deliver every object byte. An aborted run is also incomplete. |
| `failed_slabs` | `failed_slabs` is not empty. At least one slab never reached its minimum shard count. |
| `too_many_transport_errors` | Transport failures are at least `limits.max_transport_failure_percent` (5) percent of `shards_attempted`. |
| `too_few_shards_attempted` | `shards_attempted` is below `limits.min_shards_attempted`, which is `total_slabs * limits.min_shards_per_slab` (10 attempts per slab). A run that stops after a few slabs fails this check. |

Only `out_of_funds` counts toward `peak_fund_refusals_per_slab` and `fund_refusals_total`. That kind is RHP4 payment code 5 with the description `not enough funds`, or the SDK mock wording `insufficient funds`. `not enough host funds` is the host's own wallet and is `host_refused_other`.

`peak_refusals_per_slab` still counts every failure, including transport. A funding decision uses `peak_fund_refusals_per_slab`, and only when `valid` is true and `exit_code` is 0.

### Fields

| Field | Type | Notes |
|---|---|---|
| `schema_version` | number | `2`. |
| `started_at` | string | UTC RFC3339, seconds, `Z` suffix. Start of this download. |
| `finished_at` | string | UTC RFC3339, seconds, `Z` suffix. End of this download. |
| `object_key` | string | Hex id of the object that was read. |
| `profile` | string | CLI `--profile` name. The app key is not written. |
| `sdk_commit` | string | Full git commit from build time. Omitted when git was not available. |
| `download_completed` | bool | The read returned every object byte and did not error. |
| `download_duration_ms` | number | Download duration. Original field. |
| `valid` | bool | See the reasons above. |
| `exit_code` | number | `0` or `1`, matching `valid`. |
| `invalid_reasons` | array of strings | Empty when `valid` is true. |
| `total_slabs` | number | Slabs in the object manifest. Original field. |
| `failed_slabs` | array of numbers | Slab indexes that missed their minimum shard count. Original field. A non-empty array makes `valid` false. |
| `shards_attempted` | number | Successes plus failures. |
| `shards_succeeded` | number | Shard reads that completed. |
| `total_refusals` | number | Failure count of every kind. Original field. |
| `distinct_hosts_refused` | number | Hosts with at least one failure of any kind. Original field. |
| `peak_refusals_per_slab` | number | Worst slab, counting every kind. Original field. |
| `peak_slab_index` | number or null | Slab that hit `peak_refusals_per_slab`. Original field. |
| `peak_fund_refusals_per_slab` | number | Worst slab, counting only `out_of_funds`. |
| `peak_fund_slab_index` | number or null | Slab that hit the fund peak. |
| `fund_refusals_total` | number | `out_of_funds` events. |
| `failure_counts` | object | `out_of_funds`, `transport`, `host_refused_other`, `unknown`, each a number. |
| `per_host` | array | One object per host with a failure: `host_key` plus the same four counts. |
| `cycle_buckets` | array | Every kind of failure, in 2-minute windows from download start. Original field. Each item has `funding_cycle`, `refusal_count`, and `distinct_hosts_refused`. |
| `events` | array | One object per failure. Original fields `host_key`, `shard_index`, `slab_index`, `since_download_start_ms`, `funding_cycle`, `elapsed_ms`, and `error`, plus `kind`. |
| `limits` | object | `min_shards_attempted` (the floor for this object), `min_shards_per_slab` (10), `max_transport_failure_percent` (5). |

`events[].kind` is `out_of_funds`, `transport`, `host_refused_other`, or `unknown`. `events[].error` is the SDK display text and is not renamed.
