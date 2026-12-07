---
name: aiops-coverage-map
description: Shipped docs/aiops/aiops-coverage-map.md (per-failure-mode detection coverage) + live-cluster facts found while writing it
metadata:
  type: project
---

Shipped `docs/aiops/aiops-coverage-map.md` 2026-08-10, linked from `docs/aiops/README.md`. Reorganises the
guard's coverage **per failure mode** (OOM kill, memory leak single/fleet-wide, CPU throttle vs. PSI
starvation, hung requests, lock contention, scrape saturation, bad rollout, GC pathology, thread-pool queue,
error rate) instead of per channel — [[project_anomaly_guard_adding_metric_runbook]] and the metrics
catalogue are per-channel, this is per-failure. Status vocabulary: detected live-verified / detected
fixture-proven only / structurally undetectable / uncovered today (mechanism exists-not-deployed vs. no
mechanism) / unknown.

**Live-cluster facts found this session (read-only, `kubectl -n lab`), not previously recorded anywhere:**
- `AN-D12`'s `ErrorRate`-unbind fix IS applied on the live ConfigMap (not just committed) — corrects
  `docs/TASKS.md`'s own "not yet applied" note, which is stale as of 2026-08-10.
- **All twelve `lab-workload` replicas now carry a `1`-core CPU limit.** Checked-in manifest
  `k8s/lab/workload.yaml:64-66` still says `limits: cpu: 200m` — live/repo drift, undocumented, not touched.
  Means `CpuThrottleRatio`'s "peer group of one" caveat (from `AN-D7`, when only the throttle-test pod had a
  limit) is stale for the current cluster — full 12-pod peer group exists today.
- `AN-D9`'s `ScrapeCoverage` custom channel is implemented + mutation-tested but **confirmed absent from the
  live `customMetrics` block** — only 5 custom channels are deployed (`GcCommittedBytes`, `ActiveRequests`,
  `LockContentions`, `Exceptions`, `CpuPressure`), matching `aiops-metrics-catalogue.md`'s count exactly.
  "Built" and "protecting this cluster" are different claims for this channel.
- `GcPauseRatio` and `GcCommittedBytes` (custom) are bound but have **no armed rule threshold** in the live
  config — relative families can fire, no absolute backstop exists.
- `ThreadPoolQueueLength` is bound (has a PromQL query) but has **zero entries in `thresholds`** — a
  `MetricIndex` member that is queried but never gated by anything.

Verification method for "is X live, not just in the repo": `kubectl -n lab get configmap
anomaly-guard-config -o jsonpath={.data['guard\.json']}` then parse as JSON and check `metrics`/
`customMetrics`/`thresholds`/`rules` directly — cheaper and more certain than diffing YAML against the
checked-in `k8s/anomaly-guard/*.json`.
