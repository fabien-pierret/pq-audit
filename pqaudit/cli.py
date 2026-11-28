"""Command-line interface for PQ-Audit (`pqaudit`)."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from .bitcoin import audit_bitcoin_address
from .core import (
    PrivateKeyRejectedError,
    SurfaceAuditResult,
    aggregate_portfolio_minimax,
    detect_target_type,
    evaluate_mosca_hndl,
    verify_utxo_migration,
)
from .evm_solana import audit_ethereum_address, audit_solana_address
from .tls_scanner import audit_tls_domain


def scan_target(raw_target: str, timeout: float = 10.0) -> SurfaceAuditResult:
    """Auto-detect target type and execute live read-only cryptographic audit."""
    kind, norm = detect_target_type(raw_target)
    if kind == "bitcoin":
        return audit_bitcoin_address(norm, timeout=timeout)
    if kind == "ethereum":
        return audit_ethereum_address(norm, timeout=timeout)
    if kind == "solana":
        return audit_solana_address(norm, timeout=timeout)
    if kind == "tls":
        return audit_tls_domain(norm, timeout=timeout)
    raise ValueError(f"Unsupported target type: {kind}")


def _print_human_report(res: SurfaceAuditResult) -> None:
    print("=" * 72)
    print(f"PQ-AUDIT SURVIVAL REPORT  |  GRADE: {res.grade}  ({res.survival_score}/100)")
    print("=" * 72)
    print(f"Target:         {res.target} [{res.target_type.upper()}]")
    print(f"Exposure Level: {res.exposure_level} ({res.exposure_label})  |  Risk R = {res.risk:.2f}")
    print(f"Verdict:        {res.headline}")
    print(f"Summary:        {res.plain_english_summary}")
    print(f"Math Basis:     {res.cryptographic_basis}")
    print(f"Reality Check:  {res.quantum_woo_reality_check}")
    print("Action Plan:")
    for idx, step in enumerate(res.action_plan, start=1):
        print(f"  {idx}. {step}")
    print(f"Receipt SHA256: {res.receipt_sha256}")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pqaudit",
        description=(
            "PQ-Audit — Formally Verified Minimax Post-Quantum & Cryptanalysis Survival Scanner "
            "(100% read-only; NEVER pass private keys or seed phrases)."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Audit a single public BTC/ETH/SOL address or HTTPS domain")
    p_scan.add_argument("target", help="Public address or domain URL (NEVER private keys)")
    p_scan.add_argument("--timeout", type=float, default=10.0)
    p_scan.add_argument("--json", action="store_true", dest="as_json")

    p_port = sub.add_parser("portfolio", help="Minimax multi-asset / multi-domain survival audit")
    p_port.add_argument("targets", nargs="+", help="Two or more public addresses and/or HTTPS domains")
    p_port.add_argument("--tau", type=float, default=0.55, help="Alert threshold tau in [0,1]")
    p_port.add_argument("--timeout", type=float, default=10.0)
    p_port.add_argument("--json", action="store_true", dest="as_json")

    p_mosca = sub.add_parser("mosca", help="Evaluate Mosca HNDL urgency inequality (X + Y > Z)")
    p_mosca.add_argument("--year", type=float, default=2026.9)
    p_mosca.add_argument("--shelf-life", type=float, required=True, help="Data confidentiality lifetime X (years)")
    p_mosca.add_argument("--migration", type=float, required=True, help="Migration duration Y (years)")
    p_mosca.add_argument("--horizon", type=float, default=2035.0, help="Target horizon year Z (e.g., NIST 2035)")

    p_mig = sub.add_parser("verify-migration", help="Verify zero-leakage UTXO migration JSON plan (Theorems 3A–3D)")
    p_mig.add_argument("plan_json", help="Path to JSON file with {unswept, inputs, outputs, fee}")

    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            res = scan_target(args.target, timeout=args.timeout)
            if args.as_json:
                print(json.dumps(res.to_dict(), indent=2))
            else:
                _print_human_report(res)
            return 0

        if args.command == "portfolio":
            results = [scan_target(t, timeout=args.timeout) for t in args.targets]
            agg = aggregate_portfolio_minimax(results, threshold_tau=args.tau)
            if args.as_json:
                print(json.dumps(agg, indent=2))
            else:
                print("=" * 72)
                print(
                    f"PQ-AUDIT PORTFOLIO MINIMAX  |  GRADE: {agg['minimax_grade']}  "
                    f"({agg['minimax_survival_score']}/100)"
                )
                print("=" * 72)
                print(f"Surfaces: {agg['surface_count']} (active: {agg['active_surface_count']})")
                print(f"Worst Surface: {agg['worst_surface']['target']} -> Grade {agg['worst_surface']['grade']}")
                print(f"Exposed Value Ratio rho_exp: {agg['exposed_value_ratio_rho']:.2%}")
                cmp = agg["naive_dashboard_comparison"]
                print(
                    f"Naive L1 Avg: {cmp['l1_mean_risk']:.3f} (Grade {cmp['l1_grade']}, "
                    f"missed_breach={cmp['l1_silently_missed_breach']}) | "
                    f"Naive L2 RMS: {cmp['l2_rms_risk']:.3f} (Grade {cmp['l2_grade']}, "
                    f"missed_breach={cmp['l2_silently_missed_breach']})"
                )
                print(f"Receipt SHA256: {agg['receipt_sha256']}")
            return 0

        if args.command == "mosca":
            out = evaluate_mosca_hndl(args.year, args.shelf_life, args.migration, args.horizon)
            print(json.dumps(out, indent=2))
            return 0

        if args.command == "verify-migration":
            with open(args.plan_json, encoding="utf-8") as fh:
                plan = json.load(fh)
            out = verify_utxo_migration(
                unswept=plan.get("unswept", []),
                inputs=plan.get("inputs", []),
                outputs=plan.get("outputs", []),
                fee=int(plan.get("fee", 0)),
            )
            print(json.dumps(out, indent=2))
            return 0 if out["clean_sweep_verified"] else 2

    except PrivateKeyRejectedError as sec_err:
        print(f"ERROR: {sec_err}", file=sys.stderr)
        return 3
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
