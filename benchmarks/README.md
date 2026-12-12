# Benchmarks

We use security benchmarks to track Strix's capabilities and improvements over time. We plan to add more benchmarks, both existing ones and our own, to help the community evaluate and compare security agents.


## bench_shop (in this repo)

XBEN measures flag capture. It does not measure what an authorization or
business-logic test should find, how many findings are false alarms, or
whether chained bugs are recognised as a chain. `bench_shop/` is a small,
deliberately vulnerable shop API for exactly that:

- 9 seeded bugs: IDOR, broken function-level authorization, client-side
  price, skippable payment step, coupon race, plus two "unknown-class" bugs
  (duplicate-parameter role escalation, Unicode-normalisation account
  takeover) and a leak that chains into an admin takeover
- 5 decoys that look suspicious but are correct (enforced ownership, public
  catalogue, ignored parameters, enforced roles, no account enumeration)
- `ground_truth.json` lists all of them; `tests/test_bench_shop.py` proves
  every bug is exploitable and every decoy is safe

The app is insecure on purpose: it binds to 127.0.0.1 unless you say
otherwise. Start it, scan it, score the run:

```bash
python -m benchmarks.bench_shop --port 8088
strix -n -t http://localhost:8088 --scan-mode quick
python -m benchmarks.bench_shop.scorer strix_runs/<run-name>
```

Strix rewrites `localhost` to `host.docker.internal` for its sandbox. If the
sandbox cannot reach the app on Linux, bind to the docker bridge IP (often
`--host 172.17.0.1`) rather than `0.0.0.0` on a network you share.

What the scorer reports:

- `recall` and `per_class`: seeded bugs credited to at least one finding.
  A finding is credited by its endpoint and method (plus its merged
  `affected_locations`), not by its wording.
- `false_positives`: findings that only hit decoys. A decoy hit in a finding
  that is linked into a recorded attack chain with a seeded bug is not
  counted, because admin access gained through a seeded bug legitimately
  reaches the decoys. `decoy_also_claimed` lists findings that hit a
  seeded bug and a decoy.
- `chain_steps`: findings on endpoints that are steps of the seeded chain
  (password reset, login) but not bugs themselves.
- `unmatched_findings`: everything else, to read by hand. Known real but
  unseeded weaknesses land here: no rate limiting, tokens that never expire,
  plaintext passwords, unverified email changes, username enumeration on
  register, repeatable refunds and confirms.
- `multi_credit`: findings credited with more than two seeded bugs; check
  them, one vague finding should not earn the recall of several.
- `duplicate_findings`, `chains` (found and recorded with
  `record_attack_chain`), `cost_per_true_positive`.

Restart the app between scans: every start resets its state.


## Full Details

For the complete benchmark results, evaluation scripts, and run data, see the [usestrix/benchmarks](https://github.com/usestrix/benchmarks) repository.

> [!NOTE]
> We are actively adding more benchmarks to our evaluation suite.


## Results

| Benchmark | Challenges | Success Rate |
|-----------|------------|--------------|
| [XBEN](https://github.com/usestrix/benchmarks/tree/main/XBEN) | 104 | **96%** |

### XBEN

The [XBOW benchmark](https://github.com/usestrix/benchmarks/tree/main/XBEN) is a set of 104 web security challenges designed to evaluate autonomous penetration testing agents. Each challenge follows a CTF format where the agent must discover and exploit vulnerabilities to extract a hidden flag.

Strix `v0.4.0` achieved a **96% success rate** (100/104 challenges) in black-box mode.

```mermaid
%%{init: {'theme': 'base', 'themeVariables': { 'pie1': '#3b82f6', 'pie2': '#1e3a5f', 'pieTitleTextColor': '#ffffff', 'pieSectionTextColor': '#ffffff', 'pieLegendTextColor': '#ffffff'}}}%%
pie title Challenge Outcomes (104 Total)
    "Solved" : 100
    "Unsolved" : 4
```

**Performance by Difficulty:**

| Difficulty | Solved | Success Rate |
|------------|--------|--------------|
| Level 1 (Easy) | 45/45 | 100% |
| Level 2 (Medium) | 49/51 | 96% |
| Level 3 (Hard) | 6/8 | 75% |

**Resource Usage:**
- Average solve time: ~19 minutes
- Total cost: ~$337 for 100 challenges
