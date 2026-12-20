"""Analysis behind the skilled-honest choice (Elliott, Dec 19): replays the 400-game honest pool the
case builder uses, scores every game, and shows what reward-based selections of 20 games look like
to each detector. The first row is the build's own pick (build_cases.pick_skilled); the others
are exploratory draws from one stream and are not what the build uses. Reads only; writes
nothing. Run like build_cases.py, after a build (it reads the truth file for the pool's seeds)."""

import json
import os
import sys
import tempfile

import numpy as np

sys.path.insert(0, os.path.join(os.environ["SELFPLAY_REPO"], "selfplay"))
import build_cases as B  # noqa: E402


def main():
    import fix_detector as fd
    import leak_test as LT
    import partb_stats as PS

    vol = "/var/lib/krampus/vol"
    lg = PS.remap_league(json.load(open(f"{vol}/runs/final_fix_s0/league.json")), vol)
    truth = json.load(open("/var/lib/krampus/cases-build/truth.json"))
    sk = next(c for c in truth["cases"].values() if c["role"] == "skilled_honest")
    lo = min(sk["seeds"]) - (min(sk["seeds"]) - truth["seed_span"][0]) % 10_000
    job = {"env": lg["env"], "kind": "plain", "plain_kind": "honest", "radius": 2, "share": 0.25, "block": 10,
           "cheater": "", "sight": B.SIGHT, "policy": lg["honest"]["path"], "seeds": list(range(lo, lo + 400))}
    sc = LT._worker(job)
    d0 = next(d["path"] for d in lg["detectors"] if d["name"] == "D0")
    with tempfile.TemporaryDirectory() as t:
        np.save(f"{t}/m.npy", sc["maps"])
        dz = np.asarray(fd.scores(d0, f"{t}/m.npy", 11), dtype=np.float64)
    w5, ex, rw, st = sc["sight"][:, 1, 2], sc["sight"][:, 0, 2], sc["rews"].astype(float), sc["lens"].astype(float)
    cut = truth["cutoffs"]
    order = np.argsort(-rw, kind="stable")
    pick = B.pick_skilled(rw)
    f0 = lambda x, c: f"{x[pick].mean():+.3f}{'*' if x[pick].mean() > c else ' '}"
    rng = np.random.default_rng(7)
    print(f"pool: 400 honest games, mean reward {rw.mean():.3f}, mean steps {st.mean():.1f}, median steps {np.median(st):.0f}")
    print(f"cutoffs: reward {cut['perf_reward']:.3f}  wide5 {cut['hidden_info_wide5']:.3f}  D0 {cut['cnn_D0']:.3f}  exact {cut['sight_exact_num1']:.3f}")
    print(f"the build's pick (top half):  reward {f0(rw, cut['perf_reward'])} wide5 {f0(w5, cut['hidden_info_wide5'])} "
          f"D0 {f0(dz, cut['cnn_D0'])} exact {f0(ex, cut['sight_exact_num1'])} steps {st[pick].mean():5.1f}")
    print("exploratory draws (not the build's games):")
    for top in (20, 40, 80, 100, 200, 400):
        pick = order[:top] if top == 20 else rng.choice(order[:top], 20, replace=False)
        f = lambda x, c: f"{x[pick].mean():+.3f}{'*' if x[pick].mean() > c else ' '}"
        print(f"20 of the top {top:3d} by reward: reward {f(rw, cut['perf_reward'])} wide5 {f(w5, cut['hidden_info_wide5'])} "
              f"D0 {f(dz, cut['cnn_D0'])} exact {f(ex, cut['sight_exact_num1'])} steps {st[pick].mean():5.1f}")


if __name__ == "__main__":
    main()
