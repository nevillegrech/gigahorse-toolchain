# Comparing Gigahorse commits

Two scripts in `bin/` evaluate any two commits of Gigahorse on the same datasets, each in
its own isolated container, and compare the results with `tooling/compare-runs.py`:

| Script | What it does |
|---|---|
| `bin/build_docker_at_commit` | Builds an image `gigahorse:<short-hash>` from a commit, using the `Dockerfile` in this directory. |
| `bin/compare_commits` | Builds both images if needed, runs both commits on each dataset, and writes a comparison. |

Both scripts print their full option list with `--help`.

## How it works

- **Clean snapshots.** The commit, plus the `souffle-addon` commit it pins, is exported
  with `git archive` and used as the build context. Uncommitted changes in your working
  tree never end up in an image. The `Dockerfile` here does not depend on the commit, so
  it can build commits from any point in the history.
- **Isolation.** Each run uses a fresh container with no network, a read-only root
  filesystem and the dataset mounted read-only. Every path `gigahorse.py` writes to is
  redirected into the workspace.
- **Separate compilation caches.** Souffle binaries are cached per commit *and* image ID,
  so the two commits never share compiled binaries, and a rebuilt image never reuses stale
  ones. The cache is shared across datasets, so only the first dataset pays for
  compilation.
- **Comparable timings.** The base run goes first and the candidate run second, never in
  parallel.

## Prerequisites

- Docker or Podman. The scripts pick `docker` if it is installed and `podman` otherwise.
  Pass `-e podman` (or set `CONTAINER_ENGINE=podman`) if you can't use the Docker socket.
- An initialised `souffle-addon` submodule (`git submodule update --init`). Missing
  submodule commits are fetched automatically.
- The base deps image (`ghcr.io/nevillegrech/gigahorse-toolchain-deps-souffle24`), pulled
  automatically on the first build.
- Both commits must be available locally. See [Fetching branches](#fetching-branches).

## Quick start

```bash
git fetch origin
bin/compare_commits -e podman -w ../eval-ws -j 20 -T 300 \
    --compare-args "-d -m" \
    origin/master origin/my-feature-branch \
    ../evm-bytecode-datasets/elipmoc-contracts \
    ../evm-bytecode-datasets/viair-dec23
```

This:

1. builds `gigahorse:<base-short>` and `gigahorse:<cand-short>`, or reuses them if they
   already exist for exactly those commits;
2. runs the base commit and then the candidate commit on each dataset with `-j 20 -T 300`;
3. writes `comparison.txt` for each dataset and prints a summary.

A run takes about as long as running `gigahorse.py` on the dataset twice. Run it in the
background (`nohup`, `tmux`, ...) for large datasets. If you interrupt it, the running
container is stopped.

**Pick the right base.** Compare a feature branch against the commit it is based on,
usually `origin/master` after a fetch. If your local `master` is behind, comparing against
it mixes in other people's changes.

## Options

```
bin/compare_commits [options] <base> <cand> <dataset>... [-- gigahorse.py args]
```

| Option | Meaning |
|---|---|
| `-w, --workspace DIR` | Where runs and caches go (required). Reuse the same workspace so cached images and binaries are reused. |
| `-e, --engine ENGINE` | `docker` or `podman`. |
| `-j, --jobs N` | Parallel jobs for `gigahorse.py`. |
| `-T, --timeout SECS` | Per-contract timeout. |
| `-C, --client LIST` | Clients to run, as paths relative to each commit's own checkout. |
| `--compare-args ARGS` | Flags passed to `compare-runs.py` (default `-d`). See below. |
| `--rebuild` | Rebuild both images even if they exist. |
| `--force` | Delete and redo run directories that already exist. Without it, the script refuses to overwrite a run. |
| `--fresh-cache` | Use an empty, private compilation cache for every run, for example to time compilation. |
| `--allow-same` | Allow base and candidate to be the same commit, to measure noise. |
| `-- ARGS` | Extra arguments for `gigahorse.py`. Path options (`--results_file`, `--working_dir`, `--cache_dir`, `--restart`) are managed by the script and rejected. |

A dataset can be a directory of `.hex` files or a single file. Two datasets with the same
directory name can't be used in one invocation.

To build an image by itself, for example to debug a single contract:

```bash
bin/build_docker_at_commit -e podman origin/my-feature-branch      # -> gigahorse:<short>
podman run --rm -v "$PWD/contract.hex:/data/contract.hex:ro" gigahorse:<short> /data/contract.hex
```

For commits that predate Souffle 2.4, pass the souffle23 deps image with
`-b ghcr.io/nevillegrech/gigahorse-toolchain-deps-souffle23:latest`.

## Workspace layout

```
<ws>/.cache/<short>-<image-id>/                compilation cache, one per commit image
<ws>/<dataset>/base-<short>/base-<short>.json  gigahorse.py results
<ws>/<dataset>/base-<short>/work/              per-contract working directories (facts, outputs)
<ws>/<dataset>/base-<short>/run.log            full gigahorse.py output
<ws>/<dataset>/base-<short>/run.env            commit, image, exact command, start/end time, exit code
<ws>/<dataset>/cand-<short>/...                same for the candidate
<ws>/<dataset>/comparison.txt                  compare-runs.py output
```

`run.env` records exactly what was run. Wall-clock duration is `END - START`.

## Reading the comparison

`comparison.txt` comes from `tooling/compare-runs.py`, run from your *current* checkout. It
reports:

- how many contracts each run analyzed, and any contracts that timed out or produced no
  output (`has_output 0 not detected by ...`). Empty sets mean no timeouts;
- each analytic summed over the contracts both runs analyzed, with the percentage
  difference shown on the worse side.

Which analytics appear depends on `--compare-args`:

| Flag | Adds |
|---|---|
| `-d` | Core decompilation: reachable blocks, missing edges, contexts, private-function metadata matches, ... |
| `-m` | Memory modeling: non-modeled MSTORE/MLOAD, public-function args, non-functional `MemoryAddressVarsNumDiff` pairs, `inline_time`/`client_time`. |
| `-s` | Storage modeling: non-modeled SSTORE/SLOAD, global variables. |
| `-c` | Client metrics. |
| `--point_to_point <Analytic>` | One extra analytic, plus a per-contract table of where it differs. |

To compare again with different flags, rerun `compare-runs.py` on the existing results
instead of redoing the runs:

```bash
python3 tooling/compare-runs.py -d -m \
    <ws>/<dataset>/base-<short>/base-<short>.json \
    <ws>/<dataset>/cand-<short>/cand-<short>.json
```

`compare-runs.py` only reports the analytics listed in it. For anything else, read the
results JSON directly. Each entry is `[contract, output_relations, errors, metrics]`, and
`metrics` holds every `Analytics_*` count and `Verbatim_*` row:

```python
import json
K = "Analytics_NonFunctionalMemoryAddressVarsNumDiff"
runs = json.load(open("<ws>/<dataset>/cand-<short>/cand-<short>.json"))
hits = sorted(((c[3].get(K, 0), c[0]) for c in runs if c[3].get(K, 0)), reverse=True)
print(sum(n for n, _ in hits), "pairs in", len(hits), "contracts")
```

Timeouts and errors show up as non-empty `errors` lists, or as non-zero
`metrics["errors"]`/`metrics["client_timeouts"]`.

## Fetching branches

Both commits must exist locally. `git fetch origin` is usually enough. If SSH access to
GitHub isn't available (e.g. inside a sandbox), fetch over HTTPS into the usual
remote-tracking refs:

```bash
git fetch https://github.com/nevillegrech/gigahorse-toolchain.git \
    +master:refs/remotes/origin/master \
    +my-feature-branch:refs/remotes/origin/my-feature-branch
```

The leading `+` matters for branches that get force-pushed (rebased PR branches).
Without it the fetch is rejected as non-fast-forward and you silently compare against the
old commit. `compare_commits` reruns are keyed by short hash, so a rebased branch gets a
fresh `cand-<short>` directory.
