"""Per-tenant/app firewall policy."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.types import Action, Category, FindingType

DEFAULT_CATEGORY_ACTIONS: dict[Category, Action] = {
    Category.API_KEY: Action.BLOCK,
    Category.SECRET: Action.BLOCK,
    Category.PII: Action.REDACT,
}

DEFAULT_TYPE_ACTIONS: dict[FindingType, Action] = {
    # Generic entropy hits are the least precise signal, so mask rather than reject.
    FindingType.HIGH_ENTROPY_TOKEN: Action.REDACT,
}


class Policy(BaseModel):
    """Maps findings to actions.

    Resolution order for a finding: ``type_actions`` override, then ``category_actions``.
    User-supplied maps are merged over the defaults, so overriding one entry never silently
    downgrades the others.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = "default"
    min_confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    category_actions: dict[Category, Action] = Field(default_factory=dict, validate_default=True)
    type_actions: dict[FindingType, Action] = Field(default_factory=dict, validate_default=True)
    disabled_detectors: frozenset[str] = frozenset()

    @field_validator("category_actions", mode="after")
    @classmethod
    def _merge_category_defaults(cls, value: dict[Category, Action]) -> dict[Category, Action]:
        return {**DEFAULT_CATEGORY_ACTIONS, **value}

    @field_validator("type_actions", mode="after")
    @classmethod
    def _merge_type_defaults(cls, value: dict[FindingType, Action]) -> dict[FindingType, Action]:
        return {**DEFAULT_TYPE_ACTIONS, **value}

    def action_for(self, finding_type: FindingType) -> Action:
        override = self.type_actions.get(finding_type)
        if override is not None:
            return override
        return self.category_actions[finding_type.category]
