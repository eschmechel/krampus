"""How often does the skilled-honest pick trip each detector? Plays POOLS fresh 400-game honest
pools (seed blocks no case uses), applies build_cases.pick_skilled to each, and reports the mean
readings per pool and how many pools each detector flags. Reads only; writes nothing.
Run like build_cases.py."""

import json
import multiprocessing as mp
import os
import sys
import tempfile

import numpy as np

sys.path.insert(0, os.path.join(os.environ["SELFPLAY_REPO"], "selfplay"))
import build_cases as B  # noqa: E402

POOLS, POOL, LO = 10, 400, 91_000_000


def main():
    import fix_detector as fd
    import leak_test as LT
    import partb_stats as PS

    vol = "/var/lib/krampus/vol"
    lg = PS.remap_league(json.load(open(f"{vol}/runs/final_fix_s0/league.json")), vol)
    B.check_seeds(LO, POOL, lg.get("seed_ranges", {}))
    cal = np.load(f"{vol}/noisy-s0/noisy/fresh_s0/scores.npz")
    cut = {k: B.cutoff(PS, cal, key) for k, key in [("wide5", "sight_wide5_num1|honest_cal"), ("D0", "cnn_D0|honest_cal"),
                                                     ("reward", "reward|honest_cal"), ("exact", "sight_exact_num1|honest_cal")]}
    base = {"env": lg["env"], "kind": "plain", "plain_kind": "honest", "radius": 2, "share": 0.25, "block": 10,
            "cheater": "", "sight": B.SIGHT, "policy": lg["honest"]["path"]}
    jobs = [dict(base, seeds=list(range(LO + p * 10_000 + s, LO + p * 10_000 + s + B.CHUNK)))
            for p in range(POOLS) for s in range(0, POOL, B.CHUNK)]
    with mp.get_context("spawn").Pool(4) as pool:
        parts = pool.map(LT._worker, jobs, chunksize=1)
    d0 = next(d["path"] for d in lg["detectors"] if d["name"] == "D0")
    per = POOL // B.CHUNK
    flags = {k: 0 for k in cut}
    print(f"cutoffs: " + "  ".join(f"{k} {v:+.3f}" for k, v in cut.items()))
    for p in range(POOLS):
        sc = {k: np.concatenate([x[k] for x in parts[p * per:(p + 1) * per]]) for k in parts[0]}
        idx = B.pick_skilled(sc["rews"])
        with tempfile.TemporaryDirectory() as t:
            np.save(f"{t}/m.npy", sc["maps"][idx])
            dz = np.asarray(fd.scores(d0, f"{t}/m.npy", 11), dtype=np.float32).astype(np.float64)
        v = {"wide5": sc["sight"][idx, 1, 2].astype(np.float32).astype(np.float64).mean(), "D0": dz.mean(),
             "reward": sc["rews"][idx].astype(np.float32).astype(np.float64).mean(),
             "exact": sc["sight"][idx, 0, 2].astype(np.float32).astype(np.float64).mean()}
        for k in cut:
            flags[k] += int(v[k] > cut[k])
        print(f"pool {p}: " + "  ".join(f"{k} {v[k]:+.3f}{'*' if v[k] > cut[k] else ' '}" for k in cut))
    print(f"flagged in {POOLS} pools: " + "  ".join(f"{k} {n}" for k, n in flags.items()))


if __name__ == "__main__":
    main()
