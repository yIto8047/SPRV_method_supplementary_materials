#!/usr/bin/env python3
"""4.4.3 節・表 12 の再現: 手続(a) の二次（人手判定）で d_i = 3 とした 3 テクニックの d_i に対する R_sum の感度.

T1190, T1566.002, T1578.002 の d_i を 3（本研究）, 4, 5（一次の機械判定のみ）
としたときの R_sum とシナリオ順位を, SPRV/SPRV_LG_LONG_scenario{A,B,C,D}.xlsx から再計算する.
使い方: python scripts/sensitivity_di_adjust.py   （リポジトリ直下で実行）
"""
import collections, os
import openpyxl

BETA, DMAX = 0.1, 5
ADJUSTED = {"T1190", "T1566.002", "T1578.002"}
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def mi(d):
    return BETA + (1 - d / DMAX) * (1 - BETA)  # 式 (14)


def load(sc):
    ws = openpyxl.load_workbook(os.path.join(ROOT, "SPRV", f"SPRV_LG_LONG_scenario{sc}.xlsx"), data_only=True)["LONG"]
    rows = list(ws.iter_rows(values_only=True))
    head = rows[0]
    trees = collections.defaultdict(list)
    for r in rows[1:]:
        if r[0] is None:
            continue
        d = dict(zip(head, r))
        trees[d["AttackTree_ID"]].append((d["Step_num"], d["Technique_ID"], d["Pi"], d["Ci"], d["Mi_Current"]))
    return trees


def rsum(trees, d_adj):
    total = 0.0
    for steps in trees.values():
        r = 1.0
        for _, tid, p, c, m in sorted(steps):
            m_use = mi(d_adj) if tid in ADJUSTED else m
            r *= min(1.0, p * m_use * c)  # 式 (4)・(5)
        total += r
    return total


def main():
    data = {sc: load(sc) for sc in "ABCD"}
    lines = ["d_i_of_3_techniques,A,B,C,D,ranking"]
    for d_adj, label in ((5, "5 (machine screening only)"), (4, "4"), (3, "3 (this study)")):
        res = {sc: rsum(data[sc], d_adj) for sc in "ABCD"}
        rank = " > ".join(sorted(res, key=lambda k: -res[k]))
        lines.append(f"{label}," + ",".join(f"{res[sc]:.6f}" for sc in "ABCD") + f",{rank}")
    out = "\n".join(lines)
    print(out)
    os.makedirs(os.path.join(HERE, "results"), exist_ok=True)
    with open(os.path.join(HERE, "results", "sensitivity_di_adjust.csv"), "w", encoding="utf-8") as f:
        f.write(out + "\n")


if __name__ == "__main__":
    main()
