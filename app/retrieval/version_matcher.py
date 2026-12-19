from dataclasses import dataclass
from typing import Literal

from packaging.version import InvalidVersion, Version

MatchStatus = Literal["confirmed", "not_affected", "manual_review"]


@dataclass(frozen=True)
class VersionRule:
    version_exact: str | None = None
    version_start_inc: str | None = None
    version_start_exc: str | None = None
    version_end_inc: str | None = None
    version_end_exc: str | None = None


def _safe_parse(raw: str | None) -> Version | None:
    if not raw:
        return None
    try:
        return Version(raw.strip())
    except InvalidVersion:
        return None


def match_version_rule(asset_version: str, rule: VersionRule) -> MatchStatus:
    asset_raw = asset_version.strip()

    # 1. Exact version rule (CPE'de tek sürüm belirtilmişse)
    if rule.version_exact:
        exact_raw = rule.version_exact.strip()
        if asset_raw.lower() == exact_raw.lower():
            return "confirmed"
        a_ver = _safe_parse(asset_raw)
        r_ver = _safe_parse(exact_raw)
        if a_ver is not None and r_ver is not None:
            return "confirmed" if a_ver == r_ver else "not_affected"
        return "manual_review"

    # 2. Range bounds kontrolü
    bounds = {
        "start_inc": rule.version_start_inc,
        "start_exc": rule.version_start_exc,
        "end_inc": rule.version_end_inc,
        "end_exc": rule.version_end_exc,
    }
    if not any(bounds.values()):
        # CPE'de sürüm wildcard (*) ve aralık sınırı yok -> kesin karar verme
        return "manual_review"

    asset_ver = _safe_parse(asset_raw)
    if asset_ver is None:
        return "manual_review"

    parsed_bounds: dict[str, Version] = {}
    for key, raw_val in bounds.items():
        if raw_val:
            parsed = _safe_parse(raw_val)
            if parsed is None:
                return "manual_review"
            parsed_bounds[key] = parsed

    if "start_inc" in parsed_bounds and asset_ver < parsed_bounds["start_inc"]:
        return "not_affected"
    if "start_exc" in parsed_bounds and asset_ver <= parsed_bounds["start_exc"]:
        return "not_affected"
    if "end_inc" in parsed_bounds and asset_ver > parsed_bounds["end_inc"]:
        return "not_affected"
    if "end_exc" in parsed_bounds and asset_ver >= parsed_bounds["end_exc"]:
        return "not_affected"

    return "confirmed"


def evaluate_asset_against_rules(
    asset_version: str, rules: list[VersionRule]
) -> MatchStatus:
    if not rules:
        return "not_affected"

    saw_manual_review = False
    for rule in rules:
        status = match_version_rule(asset_version, rule)
        if status == "confirmed":
            return "confirmed"
        if status == "manual_review":
            saw_manual_review = True

    return "manual_review" if saw_manual_review else "not_affected"


if __name__ == "__main__":
    cases = [
        ("15.4", VersionRule(version_start_inc="15.0", version_end_exc="15.5"), "confirmed"),
        ("15.5", VersionRule(version_start_inc="15.0", version_end_exc="15.5"), "not_affected"),
        ("15.4", VersionRule(version_exact="15.4.0"), "confirmed"),
        ("9.3p1", VersionRule(version_start_inc="8.5", version_end_exc="9.8"), "manual_review"),
        ("9.3p1", VersionRule(version_exact="9.3p1"), "confirmed"),
        ("1.24.0", VersionRule(), "manual_review"),
    ]
    for asset_v, rule, expected in cases:
        got = match_version_rule(asset_v, rule)
        assert got == expected, f"Fail: {asset_v} vs {rule} -> {got} != {expected}"
    print(f"VERSION MATCHER OK ({len(cases)}/{len(cases)} tests passed)")
