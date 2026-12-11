"""What is being started, and a company's create answers.

The same checks the Lightbulb server makes (CompanyLaunchPlaybook in
springboot-server): a kind is ``company``, ``product`` or ``other``; company
answers are only taken with ``kind=company`` and carry at most ``sells``,
``country``, ``sales_channel`` and ``existing_accounts``.  Nothing here acts.
"""

from __future__ import annotations

from typing import Any, Mapping

PROJECT_KINDS: tuple[str, ...] = ("company", "product", "other")
SALES_CHANNELS: tuple[str, ...] = ("online_store", "services", "both")
COMPANY_ACCOUNTS: tuple[str, ...] = (
    "shopify", "stripe", "xero", "quickbooks", "hubspot", "gmail", "microsoft", "meta", "linkedin", "tiktok", "github",
)
_ANSWER_KEYS = frozenset({"sells", "country", "sales_channel", "existing_accounts"})


def normalize_project_kind(kind: Any) -> str:
    """``company``, ``product`` or ``other``; ``""`` when none was given."""

    if kind is None:
        return ""
    if not isinstance(kind, str):
        raise ValueError("kind must be company, product or other")
    value = kind.strip().lower()
    if not value:
        return ""
    if value not in PROJECT_KINDS:
        raise ValueError("kind must be company, product or other")
    return value


def _bounded_text(value: Any, limit: int, field: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"company.{field} must be text")
    text = value.strip()
    if len(text) > limit:
        raise ValueError(f"company.{field} must be at most {limit} characters")
    return text


def normalize_company_answers(kind: str, answers: Mapping[str, Any] | None) -> dict[str, Any]:
    """The checked company answers, or ``{}`` when none were given."""

    if not answers:
        return {}
    if not isinstance(answers, Mapping):
        raise ValueError("company must be an object")
    if kind != "company":
        raise ValueError("company answers need kind=company")
    unknown = sorted(set(answers) - _ANSWER_KEYS)
    if unknown:
        raise ValueError(f"Unknown company answer: {unknown[0]}")
    out: dict[str, Any] = {}
    sells = _bounded_text(answers.get("sells"), 500, "sells")
    if sells:
        out["sells"] = sells
    country = _bounded_text(answers.get("country"), 80, "country")
    if country:
        out["country"] = country
    channel = _bounded_text(answers.get("sales_channel"), 40, "sales_channel").lower()
    if channel:
        if channel not in SALES_CHANNELS:
            raise ValueError("company.sales_channel must be online_store, services or both")
        out["sales_channel"] = channel
    accounts = answers.get("existing_accounts")
    if accounts is not None:
        if not isinstance(accounts, list) or len(accounts) > len(COMPANY_ACCOUNTS):
            raise ValueError("company.existing_accounts must be a short list of connectors")
        named: list[str] = []
        for item in accounts:
            provider = str(item or "").strip().lower()
            if provider not in COMPANY_ACCOUNTS:
                raise ValueError(f"company.existing_accounts has an unknown connector: {provider}")
            if provider not in named:
                named.append(provider)
        out["existing_accounts"] = named
    return out
