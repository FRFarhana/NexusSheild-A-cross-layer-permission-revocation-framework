# Benchmark
200 policy trials: 4 profiles × 10 seeds × 5 strategies. 150 events per seed, 4 principals, 5 files and refresh interval 5. Raw outputs accompany this file.

Mixed profile (sum across ten seeds):
| Policy | Active attempts | Unsafe allows | Incorrect denies | Full ACL checks | Epoch checks | Active invalidation/refresh visits | Unrelated invalidations |
|---|---:|---:|---:|---:|---:|---:|---:|
| Initial |1107|243|0|1345|0|0|0|
| Continuous |1107|0|0|2452|0|0|0|
| Periodic |1107|3|4|33538|0|32193|0|
| Global |1107|0|0|2379|0|26847|26181|
| CRAC |1107|0|0|1573|1107|666|0|

CRAC, Continuous and Global had zero stale decisions in all four model profiles. Initial allowed 243/67/285/81 revoked operations (mixed/stable/churn/io-heavy); periodic allowed 3/3/6/1 respectively. CRAC marks only matching indexed entries, but checks epochs at every access and stores dependency metadata. In mixed profile it performs 879 fewer ACL lookups than continuous, plus 1107 epoch comparisons, so total logical operations and actual runtime cannot be inferred from ACL lookups alone. Global invalidation visits 26,847 active entries while CRAC visits 666 on the mixed run. Both strategies satisfy the model's atomic strict use-time requirement.

Results are synthetic, descriptive and conditional on the model. No claim of real kernel security assurance.
