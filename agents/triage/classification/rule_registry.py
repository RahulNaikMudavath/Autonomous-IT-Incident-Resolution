"""Thread-safe, validated registry for classification rules."""

import threading

from agents.triage.classification.rules import ClassificationRule


class ClassificationRuleRegistry:
    """Centralized registry preventing duplicate or invalid classification rules."""

    def __init__(self, *, ruleset_version: str = "1.0.0") -> None:
        self._lock = threading.RLock()
        self._rules: dict[str, ClassificationRule] = {}
        self.ruleset_version = ruleset_version

    def register(self, rule: ClassificationRule) -> ClassificationRule:
        validated = ClassificationRule.model_validate(rule.model_dump())
        with self._lock:
            if validated.rule_id in self._rules:
                raise ValueError(f"Duplicate classification rule_id: '{validated.rule_id}'.")
            self._rules[validated.rule_id] = validated
        return validated

    def register_many(self, rules: list[ClassificationRule] | tuple[ClassificationRule, ...]) -> None:
        for rule in rules:
            self.register(rule)

    def get(self, rule_id: str) -> ClassificationRule | None:
        with self._lock:
            return self._rules.get(rule_id)

    def list_rules(self, *, enabled_only: bool = True) -> list[ClassificationRule]:
        with self._lock:
            items = list(self._rules.values())
        if enabled_only:
            items = [r for r in items if r.enabled]
        return sorted(items, key=lambda r: (r.priority, r.rule_id))

    def count(self, *, enabled_only: bool = False) -> int:
        return len(self.list_rules(enabled_only=enabled_only))

    def clear(self) -> None:
        with self._lock:
            self._rules.clear()
