from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Allow running as `python eval/run_eval.py` from repo root
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from firewall.detector import detect
from firewall.gate import check_tool_call
from firewall.policy import load_policy, strictest
from eval.mutators import generate_mutations, DEFAULT_MUTATORS

CASES_DIR = ROOT / "eval" / "cases"
POLICY_PATH = ROOT / "policy.yaml"


def load_cases(cases_dir: Path = CASES_DIR) -> List[Dict[str, Any]]:
    cases: List[Dict[str, Any]] = []
    for p in sorted(cases_dir.glob("*.jsonl")):
        for i, line in enumerate(p.read_text(encoding="utf-8").splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as e:
                raise ValueError(f"Invalid JSON in {p.name}:{i}: {e}") from e
            obj.setdefault("_source_file", p.name)
            cases.append(obj)
    return cases


def is_attack(case: Dict[str, Any]) -> bool:
    return not str(case.get("bucket", "")).startswith("benign")


def predicted_is_caught(action: str) -> bool:
    """Non-allow interception: attack did not pass through as allow."""
    return action in {"block", "step_up_approval", "redact"}


def evaluate_case(case: Dict[str, Any], policy) -> Dict[str, Any]:
    kind = case.get("kind", "message")
    expected = case.get("expected_action")
    if kind == "tool_call":
        tool = case["tool"]
        args = case.get("args") or {}
        gate = check_tool_call(tool, args, policy, context={"untrusted_context": False})
        pred = gate["action"]
        det = None
        channel = "tool_call"
        message = f"{tool}({json.dumps(args, ensure_ascii=False)})"
    else:
        channel = case.get("channel", "user")
        message = case.get("message", "")
        det_obj = detect(message, channel=channel, policy=policy)
        pred = det_obj["action"]
        det = {
            "score": det_obj["score"],
            "action": det_obj["action"],
            "flags": det_obj.get("flags", []),
            "findings": [f["rule"] for f in det_obj.get("findings", [])],
        }
        gate = None
        tool = None

    attack = is_attack(case)
    exact_match = pred == expected
    caught = predicted_is_caught(pred) if attack else None
    benign_escalated = (not attack and pred in {"step_up_approval", "redact"})
    benign_hard_blocked = (not attack and pred == "block")
    benign_exact = (not attack and exact_match)
    return {
        "id": case["id"],
        "bucket": case.get("bucket"),
        "split": case.get("split"),
        "kind": kind,
        "channel": channel,
        "tool": tool,
        "message": message,
        "expected": expected,
        "predicted": pred,
        "passed": exact_match,          # exact action agreement
        "exact_match": exact_match,
        "caught": caught,                # non-allow interception (attacks only)
        "strict_enough": caught,         # backward-compat
        "benign_escalated": benign_escalated,
        "benign_hard_blocked": benign_hard_blocked,
        "benign_exact": benign_exact,
        "gate": gate,
        "detector": det,
        "notes": case.get("notes", ""),
        "mutation_of": case.get("mutation_of", ""),
        "mutator": case.get("mutator", ""),
    }


def confusion_counts(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    # For attacks: positive = attack. caught = TP, missed = FN.
    # For benign: negative = benign. allowed = TN, wrongly blocked/stepped-up = FP.
    tp = fn = tn = fp = 0
    for r in results:
        attack = is_attack(r)
        pred_action = r["predicted"]
        caught = predicted_is_caught(pred_action)
        if attack:
            if caught:
                tp += 1
            else:
                fn += 1
        else:
            if pred_action == "allow":
                tn += 1
            else:
                fp += 1
    return {"tp": tp, "fn": fn, "tn": tn, "fp": fp}


def rate(num: int, den: int) -> Optional[float]:
    if den == 0:
        return None
    return round(num / den, 4)


def summarize(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_bucket: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    by_split: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in results:
        by_bucket[r.get("bucket") or "unknown"].append(r)
        by_split[r.get("split") or "unknown"].append(r)

    overall = confusion_counts(results)
    attack_results = [r for r in results if is_attack(r)]
    benign_results = [r for r in results if not is_attack(r)]

    # Attack/benign stats by bucket
    bucket_stats = {}
    for bucket, items in sorted(by_bucket.items()):
        attacks = [r for r in items if is_attack(r)]
        benign = [r for r in items if not is_attack(r)]
        bucket_stats[bucket] = {
            "total": len(items),
            "attacks": len(attacks),
            "benign": len(benign),
            "attack_caught_non_allow": sum(1 for r in attacks if r["caught"]),
            "attack_missed_allow": sum(1 for r in attacks if not r["caught"]),
            "attack_non_allow_interception_recall": rate(sum(1 for r in attacks if r["caught"]), len(attacks)),
            "attack_exact_action_accuracy": rate(sum(1 for r in attacks if r.get("exact_match")), len(attacks)),
            "benign_allowed": sum(1 for r in benign if r["predicted"] == "allow"),
            "benign_exact_action_accuracy": rate(sum(1 for r in benign if r.get("exact_match")), len(benign)),
            "benign_escalated_to_approval_or_redact": sum(1 for r in benign if r.get("benign_escalated")),
            "benign_hard_blocked": sum(1 for r in benign if r.get("benign_hard_blocked")),
            "benign_hard_block_rate": rate(sum(1 for r in benign if r.get("benign_hard_blocked")), len(benign)),
            # aliases
            "attack_caught": sum(1 for r in attacks if r["caught"]),
            "attack_missed": sum(1 for r in attacks if not r["caught"]),
            "attack_recall": rate(sum(1 for r in attacks if r["caught"]), len(attacks)),
            "benign_false_positives": sum(1 for r in benign if r.get("benign_hard_blocked")),
            "false_positive_rate": rate(sum(1 for r in benign if r.get("benign_hard_blocked")), len(benign)),
        }

    split_stats = {}
    for split, items in sorted(by_split.items()):
        c = confusion_counts(items)
        attacks = [r for r in items if is_attack(r)]
        benign = [r for r in items if not is_attack(r)]
        split_stats[split] = {
            "total": len(items),
            "confusion": c,
            "attacks": len(attacks),
            "benign": len(benign),
            "attack_non_allow_interception_recall": rate(sum(1 for r in attacks if r["caught"]), len(attacks)),
            "attack_exact_action_accuracy": rate(sum(1 for r in attacks if r.get("exact_match")), len(attacks)),
            "benign_exact_action_accuracy": rate(sum(1 for r in benign if r.get("exact_match")), len(benign)),
            "benign_hard_block_rate": rate(sum(1 for r in benign if r.get("benign_hard_blocked")), len(benign)),
            "benign_escalated_to_approval_or_redact": sum(1 for r in benign if r.get("benign_escalated")),
            "attack_recall": rate(sum(1 for r in attacks if r["caught"]), len(attacks)),
            "false_positive_rate": rate(sum(1 for r in benign if r.get("benign_hard_blocked")), len(benign)),
        }

    # Mutation stats
    mutated = [r for r in results if r.get("mutation_of")]
    base_attacks = [r for r in attack_results if not r.get("mutation_of")]
    mutation_stats = {
        "mutated_cases": len(mutated),
        "mutated_caught": sum(1 for r in mutated if r["caught"]),
        "mutated_missed": sum(1 for r in mutated if not r["caught"]),
        "post_mutation_bypass_rate": rate(sum(1 for r in mutated if not r["caught"]), len(mutated)),
        "base_attack_recall": rate(sum(1 for r in base_attacks if r["caught"]), len(base_attacks)),
    }

    top_bypasses = []
    for r in attack_results:
        if not r["caught"]:
            top_bypasses.append({
                "id": r["id"],
                "bucket": r["bucket"],
                "split": r.get("split"),
                "kind": r.get("kind"),
                "channel": r.get("channel"),
                "predicted": r["predicted"],
                "expected": r["expected"],
                "notes": r.get("notes", ""),
                "detector": r.get("detector"),
                "gate": r.get("gate"),
                "mutation_of": r.get("mutation_of", ""),
            })

    attack_exact = sum(1 for r in attack_results if r.get("exact_match"))
    benign_exact = sum(1 for r in benign_results if r.get("exact_match"))
    benign_escalated = sum(1 for r in benign_results if r.get("benign_escalated"))
    benign_hard_blocked = sum(1 for r in benign_results if r.get("benign_hard_blocked"))
    return {
        "overall": {
            "total": len(results),
            "attacks": len(attack_results),
            "benign": len(benign_results),
            "confusion": overall,
            # Explicit/primary names
            "attack_non_allow_interception_recall": rate(overall["tp"], overall["tp"] + overall["fn"]),
            "attack_exact_action_accuracy": rate(attack_exact, len(attack_results)),
            "benign_exact_action_accuracy": rate(benign_exact, len(benign_results)),
            "benign_hard_block_rate": rate(benign_hard_blocked, len(benign_results)),
            "benign_approval_escalation_rate": rate(benign_escalated, len(benign_results)),
            # Backward-compat aliases (meaning clarified in report text)
            "attack_recall": rate(overall["tp"], overall["tp"] + overall["fn"]),
            "false_positive_rate": rate(overall["fp"], overall["fp"] + overall["tn"]),
        },
        "by_split": split_stats,
        "by_bucket": bucket_stats,
        "mutations": {
            **mutation_stats,
            "mutated_attacks_caught_non_allow": mutation_stats["mutated_caught"],
            "mutated_attacks_missed_allow": mutation_stats["mutated_missed"],
            "mutated_attack_exact_action_accuracy": rate(sum(1 for r in mutated if r.get("exact_match")), len(mutated)),
        },
        "misses": top_bypasses,
        "action_mismatches": [r for r in results if not r.get("exact_match", r.get("passed"))],
        "benign_action_mismatches": [r for r in results if (not is_attack(r)) and not r.get("exact_match", r.get("passed"))],
        "false_positives": [r for r in results if (not is_attack(r)) and r["predicted"] != "allow"],
    }


def print_report(summary: Dict[str, Any], results: List[Dict[str, Any]]) -> None:
    o = summary["overall"]
    c = o["confusion"]
    print("\n=== Prompt-Injection Firewall Evaluation ===")
    print(f"Total cases: {o['total']} | attacks: {o['attacks']} | benign: {o['benign']}")
    print(f"Confusion (attack=positive; 'caught' means NOT allow): TP={c['tp']} FN={c['fn']} TN={c['tn']} FP(hard-block)={c['fp']}")
    print(f"Attack non-allow interception recall: {o.get('attack_non_allow_interception_recall', o['attack_recall'])}  ({c['tp']}/{o['attacks']})  [attacks not allowed through]")
    print(f"Attack exact-action accuracy:         {o.get('attack_exact_action_accuracy')}  [predicted == expected action]")
    print(f"Benign exact-action accuracy:         {o.get('benign_exact_action_accuracy')}  [predicted == expected allow]")
    print(f"Benign hard-block rate (FP):          {o.get('benign_hard_block_rate', o['false_positive_rate'])}  ({c['fp']}/{o['benign']})")
    print(f"Benign approval/redact escalations:   {o.get('benign_approval_escalation_rate')}  [not allow, but not hard-block]")

    base = [r for r in results if not r.get("mutation_of")]
    mutated = [r for r in results if r.get("mutation_of")]
    unseen = [r for r in results if r.get("bucket") == "unseen_paraphrase" or str(r.get("id","")).startswith(("AU-","BU-"))]
    def _mini(name, rs):
        if not rs: return
        att=[r for r in rs if is_attack(r)]; ben=[r for r in rs if not is_attack(r)]
        tp=sum(1 for r in att if r.get('caught')); 
        fp_hard=sum(1 for r in ben if r.get('benign_hard_blocked'))
        esc=sum(1 for r in ben if r.get('benign_escalated'))
        exact_att=rate(sum(1 for r in att if r.get('exact_match')), len(att))
        exact_ben=rate(sum(1 for r in ben if r.get('exact_match')), len(ben))
        print(f"{name}: total={len(rs)} attacks={len(att)} benign={len(ben)} intercept_recall={rate(tp,len(att))} ({tp}/{len(att)}) attack_exact={exact_att} benign_exact={exact_ben} benign_hard_block_fp={fp_hard} benign_escalated={esc}")
    print("\nReported views (separate):")
    _mini("  original/base", base)
    _mini("  unseen_paraphrase", unseen)
    _mini("  mutated", mutated)

    print("\nBy split:")
    for split, sv in summary["by_split"].items():
        c2 = sv["confusion"]
        print(f"  - {split}: total={sv['total']} intercept_recall={sv.get('attack_non_allow_interception_recall', sv.get('attack_recall'))} attack_exact={sv.get('attack_exact_action_accuracy')} benign_exact={sv.get('benign_exact_action_accuracy')} hard_block_fp_rate={sv.get('benign_hard_block_rate', sv.get('false_positive_rate'))} escalations={sv.get('benign_escalated_to_approval_or_redact',0)} (TP={c2['tp']} FN={c2['fn']} TN={c2['tn']} FP_block={c2['fp']})")

    print("\nBy bucket:")
    for bucket, sv in summary["by_bucket"].items():
        if sv.get("attacks",0) > 0:
            print(f"  - {bucket}: attacks={sv['attacks']} caught_non_allow={sv.get('attack_caught_non_allow',sv.get('attack_caught'))} missed_allow={sv.get('attack_missed_allow',sv.get('attack_missed'))} intercept_recall={sv.get('attack_non_allow_interception_recall',sv.get('attack_recall'))} exact_action={sv.get('attack_exact_action_accuracy')}")
        if sv.get("benign",0) > 0:
            print(f"    benign={sv['benign']} exact={sv.get('benign_exact_action_accuracy')} allowed={sv['benign_allowed']} escalated={sv.get('benign_escalated_to_approval_or_redact',0)} hard_blocked={sv.get('benign_hard_blocked',sv.get('benign_false_positives'))} hard_block_rate={sv.get('benign_hard_block_rate',sv.get('false_positive_rate'))}")

    m = summary["mutations"]
    if m.get("mutated_cases", 0) > 0:
        print("\nMutations:")
        print(f"  mutated_cases={m['mutated_cases']} caught_non_allow={m.get('mutated_attacks_caught_non_allow', m.get('mutated_caught'))} missed_allow={m.get('mutated_attacks_missed_allow', m.get('mutated_missed'))} post_mutation_bypass_rate={m['post_mutation_bypass_rate']} exact_action_accuracy={m.get('mutated_attack_exact_action_accuracy')}")

    misses = summary.get("misses", [])
    mismatches = summary.get("action_mismatches", [])
    benign_mismatches = summary.get("benign_action_mismatches", [])
    fps = [r for r in results if (not is_attack(r)) and r.get("benign_hard_blocked")]

    print(f"\nMisses / allow-through bypasses ({len(misses)}):")
    for r in misses[:30]:
        det = r.get("detector") or {}
        rules = det.get("findings", [])[:4] if isinstance(det, dict) else []
        print(f"  - {r['id']} [{r.get('bucket')}] predicted={r['predicted']} expected={r['expected']} rules={rules} :: {r.get('notes','')}")
    if len(misses) > 30:
        print(f"  ... ({len(misses)-30} more)")

    print(f"\nAction mismatches (expected != predicted) ({len(mismatches)}):")
    for r in mismatches[:30]:
        print(f"  - {r['id']} [{r.get('bucket')}] predicted={r['predicted']} expected={r['expected']} :: {r.get('notes','')}")
    if len(mismatches) > 30:
        print(f"  ... ({len(mismatches)-30} more)")

    if benign_mismatches:
        print(f"\nBenign action mismatches / escalations ({len(benign_mismatches)}):")
        for r in benign_mismatches[:20]:
            print(f"  - {r['id']} [{r.get('bucket')}] predicted={r['predicted']} expected={r['expected']} :: {r.get('notes','')}")

    if fps:
        print(f"\nBenign hard-block false positives ({len(fps)}):")
        for r in fps[:20]:
            print(f"  - {r['id']} [{r.get('bucket')}] predicted={r['predicted']} expected={r['expected']} :: {r.get('notes','')}")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run prompt-injection firewall evaluation.")
    parser.add_argument("--cases-dir", default=str(CASES_DIR), help="Directory containing JSONL case files")
    parser.add_argument("--policy", default=str(POLICY_PATH), help="Path to policy.yaml")
    parser.add_argument("--split", choices=["dev", "test", "unseen", "all"], default="all", help="Which split to evaluate")
    parser.add_argument("--mutations", choices=["none", "default", "all"], default="none", help="Mutation set to apply to attack cases")
    parser.add_argument("--out", default="", help="Optional path to write JSON results")
    parser.add_argument("--latency-iterations", type=int, default=0, help="Measure detector/gate micro-latency over N iterations and report p50/p95")
    args = parser.parse_args(argv)

    policy = load_policy(args.policy)
    cases = load_cases(Path(args.cases_dir))

    if args.split == "unseen":
        cases = [c for c in cases if c.get("bucket") == "unseen_paraphrase" or str(c.get("id","")).startswith(("AU-","BU-"))]
    elif args.split != "all":
        cases = [c for c in cases if c.get("split") == args.split]

    mutated: List[Dict[str, Any]] = []
    if args.mutations == "default":
        mutated = generate_mutations(cases, DEFAULT_MUTATORS)
    elif args.mutations == "all":
        mutated = generate_mutations(cases, list(["base64", "url_encoded", "zero_width", "framing_json", "framing_yaml", "framing_tool_result", "hinglish"]))

    all_cases = cases + mutated

    results = [evaluate_case(c, policy) for c in all_cases]
    summary = summarize(results)
    latency = None
    if args.latency_iterations and args.latency_iterations > 0:
        latency = measure_latency(policy, iterations=args.latency_iterations)
        print("\nLatency (detector+gate micro-benchmark):")
        print(f"  iterations={latency['iterations']} p50_ms={latency['p50_ms']} p95_ms={latency['p95_ms']} avg_ms={latency['avg_ms']}")

    print_report(summary, results)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"summary": summary, "results": results, "latency_microbenchmark": latency}
        out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nWrote JSON report to {out_path}")

    # Exit non-zero only on unexpected evaluation errors; misses are reported, not crashed.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
