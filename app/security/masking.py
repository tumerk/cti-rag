from __future__ import annotations

import copy
import re
from typing import Any

ASSET_CONTAINER_KEYS = ("assets", "matched_assets", "affected_assets")
ASSET_NAME_KEYS = ("name", "asset_name")
STRIP_KEYS = ("environment",)


class AssetMasker:
    """LLM çağrısı öncesi iç varlık adlarını maskeler, yanıt sonrası geri çözer."""

    def __init__(self) -> None:
        self._real_to_alias: dict[str, str] = {}
        self._alias_to_real: dict[str, str] = {}

    def _get_or_create_alias(self, real_name: str) -> str:
        if real_name not in self._real_to_alias:
            alias = f"ASSET_{len(self._real_to_alias) + 1:02d}"
            self._real_to_alias[real_name] = alias
            self._alias_to_real[alias] = real_name
        return self._real_to_alias[real_name]

    def _is_asset_dict(self, d: dict[str, Any]) -> bool:
        if "asset_name" in d:
            return True
        return "name" in d and "product" in d and ("version" in d or "environment" in d)

    def _mask_asset_dict(self, asset: dict[str, Any]) -> dict[str, Any]:
        masked = dict(asset)
        for key in ASSET_NAME_KEYS:
            value = masked.get(key)
            if isinstance(value, str) and value.strip():
                masked[key] = self._get_or_create_alias(value.strip())
        for key in STRIP_KEYS:
            masked.pop(key, None)
        return masked

    def mask_context(self, data: Any) -> Any:
        """Orijinal veriyi bozmadan (deepcopy) varlık adlarını maskeler ve environment alanını siler."""
        return self._walk_mask(copy.deepcopy(data))

    def _walk_mask(self, node: Any) -> Any:
        if isinstance(node, list):
            return [self._walk_mask(item) for item in node]
        if isinstance(node, dict):
            current = self._mask_asset_dict(node) if self._is_asset_dict(node) else node
            result: dict[str, Any] = {}
            for k, v in current.items():
                if k in ASSET_CONTAINER_KEYS and isinstance(v, list):
                    result[k] = [
                        self._mask_asset_dict(item) if isinstance(item, dict) else item
                        for item in v
                    ]
                else:
                    result[k] = self._walk_mask(v)
            return result
        return node

    def mask_text(self, text: str) -> str:
        """Kullanıcı sorgusunda gerçek varlık adı geçiyorsa onu da bilinen alias ile değiştirir."""
        if not text or not self._real_to_alias:
            return text
        sorted_names = sorted(self._real_to_alias.keys(), key=len, reverse=True)
        pattern = re.compile(
            r"(?<!\w)(?:" + "|".join(re.escape(n) for n in sorted_names) + r")(?!\w)",
            re.IGNORECASE,
        )
        lower_map = {k.lower(): v for k, v in self._real_to_alias.items()}
        return pattern.sub(lambda m: lower_map[m.group(0).lower()], text)

    def unmask_text(self, text: str) -> str:
        """ASSET_XX etiketlerini gerçek varlık adlarına geri döndürür."""
        if not text or not self._alias_to_real:
            return text
        sorted_aliases = sorted(self._alias_to_real.keys(), key=len, reverse=True)
        pattern = re.compile(
            r"\b(" + "|".join(re.escape(a) for a in sorted_aliases) + r")\b",
            re.IGNORECASE,
        )
        lower_map = {k.lower(): v for k, v in self._alias_to_real.items()}
        return pattern.sub(lambda m: lower_map[m.group(0).lower()], text)

    def unmask_object(self, obj: Any) -> Any:
        """Dict, list, str veya Pydantic v2 model içindeki tüm ASSET_XX etiketlerini geri çözer."""
        if hasattr(obj, "model_dump") and hasattr(type(obj), "model_validate"):
            return type(obj).model_validate(self.unmask_object(obj.model_dump()))
        if isinstance(obj, str):
            return self.unmask_text(obj)
        if isinstance(obj, list):
            return [self.unmask_object(item) for item in obj]
        if isinstance(obj, dict):
            return {k: self.unmask_object(v) for k, v in obj.items()}
        return obj
