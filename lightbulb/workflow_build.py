"""Turn a plain-language objective into a reviewed, SDK-authored workflow build.

A *workflow build package* is what Lightbulb's build agents hand to a person
for review when asked to "build me an automation that does X". It is made
entirely from the SDK's business primitives:

1. pick primitives that have a Backbone workflow executor (the composable ones);
2. compile them into a ``lightbulb.business_workflow_definition.v1`` draft;
3. validate the definition locally;
4. simulate it three ways (approval gates holding, every gate approved, a
   gate rejected) with ``side_effects="none_simulation_only"``;
5. emit the exact SDK source (``build_workflow.py`` plus a pytest file) that
   reproduces the same definition, so a sandbox can re-run it and prove the
   digest matches.

Nothing here performs a network call, a connector call or a live write. The
package is a *draft*: a person reviews and publishes it in Lightbulb, where
Spring remains the only authority for scope, approval and publication.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, Iterable, List, Mapping, Optional

from lightbulb._version import __version__ as _SDK_VERSION

WORKFLOW_BUILD_PACKAGE_SCHEMA = "lightbulb.workflow_build_package.v1"
WORKFLOW_BUILD_SANDBOX_REPORT_SCHEMA = "lightbulb.workflow_build_sandbox_report.v1"
SDK_BUILD_SURFACE_SCHEMA = "lightbulb.sdk_build_surface.v1"
SDK_DISTRIBUTION = "lightbulb-sdk"
SOURCE_DIR = "sdk_build"
BUILD_SCRIPT_PATH = f"{SOURCE_DIR}/build_workflow.py"
TEST_SCRIPT_PATH = f"{SOURCE_DIR}/test_workflow.py"
README_PATH = f"{SOURCE_DIR}/README.md"
RUNTIME_INPUT_PLACEHOLDER = "<provided when the workflow runs>"
MAX_PRIMITIVES = 4
MAX_INPUT_ROUNDS = 3
_SIMULATION_OK = frozenset({"completed"})
_GATED_OK = frozenset({"needs_approval", "completed"})


def definition_digest(definition: Mapping[str, Any]) -> str:
    """Return the canonical ``sha256:`` digest of a workflow definition."""
    canonical = json.dumps(definition, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def composable_primitives() -> List[Dict[str, Any]]:
    """The business primitives a workflow draft can be compiled from.

    Only primitives with a Backbone workflow executor can become workflow
    steps; the rest run through the typed ``ProjectRuntime`` instead.
    """
    from lightbulb.business_primitives import get_business_primitive, list_business_primitives

    rows: List[Dict[str, Any]] = []
    for row in list_business_primitives(include_inputs=False):
        if not row.get("backbone_fallback_available"):
            continue
        primitive = get_business_primitive(row["id"])
        rows.append(
            {
                "primitive_ref": row["id"],
                "title": row["title"],
                "category": row["category"],
                "summary": row["summary"],
                "risk_level": row["risk_level"],
                "approval_required": bool(row["approval_required"]),
                "trigger_events": list(primitive.trigger_events),
                "emits": list(primitive.emits),
            }
        )
    return rows


_REQUEST_WORDS = frozenset(
    "build create make set setup automate automation automations workflow workflows integration integrations "
    "please can could would you me us an a the that which to for our my i want help lets let's will "
    "each every whenever when new".split()
)


def recommendation_query(objective: str) -> str:
    """The objective as catalog terms: request words dropped, simple plurals and verb forms added.

    ``recommend_business_primitives`` matches whole words, so "qualifies new
    leads" would miss ``crm.qualify_lead``; this adds "qualify" and "lead".
    """
    import re

    words = re.findall(r"[a-z0-9]+", str(objective or "").lower())
    terms: List[str] = []
    for word in words:
        if word in _REQUEST_WORDS:
            continue
        variants = [word]
        if word.endswith("ies") and len(word) > 4:
            variants.append(word[:-3] + "y")
        elif word.endswith("es") and len(word) > 4:
            variants.extend([word[:-2], word[:-1]])
        elif word.endswith("s") and len(word) > 3:
            variants.append(word[:-1])
        if word.endswith("ing") and len(word) > 5:
            variants.extend([word[:-3], word[:-3] + "e"])
        for variant in variants:
            if variant not in terms:
                terms.append(variant)
    return " ".join(terms)


def select_primitives(
    objective: str,
    requested: Optional[Iterable[str]] = None,
    *,
    limit: int = MAX_PRIMITIVES,
) -> Dict[str, Any]:
    """Choose composable primitives for an objective.

    ``requested`` (for example a model's choice) is honoured only for refs in
    the composable set; anything else is reported in ``rejected`` instead of
    being compiled, so an invented ref can never reach a draft.
    """
    from lightbulb.business_primitives import recommend_business_primitives

    allowed = {row["primitive_ref"] for row in composable_primitives()}
    selected: List[str] = []
    rejected: List[Dict[str, str]] = []
    for raw in requested or []:
        ref = str(raw or "").strip().lower()
        if not ref or ref in selected:
            continue
        if ref in allowed:
            selected.append(ref)
        else:
            rejected.append({"primitive_ref": ref, "reason": "not_composable_or_unknown"})
    source = "requested"
    if not selected:
        source = "recommended"
        clean = recommendation_query(objective)
        if clean:
            ranked = [
                row
                for row in recommend_business_primitives(clean, limit=20)
                if row["primitive_ref"] in allowed
            ]
            # Keep the strong matches only: a single shared word should not add
            # an unrelated step next to well-matched ones.
            top = max((int(row.get("score") or 0) for row in ranked), default=0)
            floor = max(1, (top + 1) // 2)
            for row in ranked:
                ref = row["primitive_ref"]
                if int(row.get("score") or 0) >= floor and ref not in selected:
                    selected.append(ref)
    return {"primitive_refs": selected[: max(1, int(limit))], "rejected": rejected, "source": source}


def _simulate_scenarios(definition: Mapping[str, Any]) -> Dict[str, Any]:
    from lightbulb.business_primitives import simulate_business_workflow

    trigger = definition.get("trigger") if isinstance(definition.get("trigger"), Mapping) else {}
    events = [str(trigger.get("event"))] if trigger.get("event") else None
    refs = list(definition.get("primitive_refs") or [])
    gated = simulate_business_workflow(dict(definition), events=events)
    approved = simulate_business_workflow(dict(definition), events=events, approvals={ref: True for ref in refs})
    rejected = None
    if gated.get("status") == "needs_approval":
        blocked = gated.get("blocked_step") or {}
        target = blocked.get("primitive_ref")
        if target:
            rejected = simulate_business_workflow(
                dict(definition), events=events, approvals={target: False}
            )
    passed = gated.get("status") in _GATED_OK and approved.get("status") in _SIMULATION_OK
    if rejected is not None:
        passed = passed and rejected.get("status") == "blocked"
    return {
        "side_effects": "none_simulation_only",
        "passed": bool(passed),
        "approval_gates_hold": gated.get("status") == "needs_approval",
        "scenarios": {
            "approval_gates_holding": gated,
            "all_gates_approved": approved,
            "gate_rejected": rejected,
        },
    }


def _missing_fields(simulation: Mapping[str, Any]) -> List[str]:
    blocked = simulation.get("blocked_step") or {}
    if simulation.get("status") != "needs_input":
        return []
    return [str(field) for field in blocked.get("missing_required_fields") or [] if field]


def compile_with_runtime_inputs(
    objective: str,
    primitive_refs: List[str],
    *,
    workflow_name: Optional[str] = None,
    trigger_event: Optional[str] = None,
    runtime_inputs: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Compile the draft, declaring any inputs the workflow needs at run time.

    Values are never persisted by the compiler (only the keys are), so the
    placeholder only marks each field as supplied when an instance starts.
    """
    from lightbulb.business_primitives import compile_business_workflow_definition

    inputs = {field: RUNTIME_INPUT_PLACEHOLDER for field in runtime_inputs or []}
    return compile_business_workflow_definition(
        objective,
        primitive_ids=primitive_refs,
        inputs=inputs or None,
        workflow_name=workflow_name or None,
        trigger_event=trigger_event or None,
        source="sdk_build_agent",
    )


def _build_args(
    objective: str,
    primitive_refs: List[str],
    workflow_name: Optional[str],
    trigger_event: Optional[str],
    runtime_inputs: List[str],
) -> Dict[str, Any]:
    return {
        "objective": objective,
        "primitive_refs": list(primitive_refs),
        "workflow_name": workflow_name or None,
        "trigger_event": trigger_event or None,
        "runtime_inputs": list(runtime_inputs),
    }


def build_source_files(args: Mapping[str, Any], expected_digest: str) -> Dict[str, str]:
    """Return the SDK source that reproduces the build, keyed by relative path.

    The arguments are embedded as a JSON string literal produced by ``repr``,
    so user text in the objective can never become code.
    """
    args_literal = repr(json.dumps(dict(args), sort_keys=True))
    build_script = f'''"""Reproduce this Lightbulb workflow build with lightbulb-sdk.

Generated by a Lightbulb build agent. Run: python {BUILD_SCRIPT_PATH}
It compiles, validates and simulates the workflow locally. It makes no network
call and no live write; publishing happens only after review in Lightbulb.
"""
import json
import sys
from pathlib import Path

try:
    from lightbulb._version import __version__ as SDK_VERSION
    from lightbulb.workflow_build import (
        compile_with_runtime_inputs,
        definition_digest,
        simulate_build,
    )
    from lightbulb.business_primitives import validate_business_workflow_definition
except ImportError:
    print("LIGHTBULB_SDK_UNAVAILABLE")
    sys.exit(3)

ARGS = json.loads({args_literal})
EXPECTED_DIGEST = {expected_digest!r}


def build():
    definition = compile_with_runtime_inputs(
        ARGS["objective"],
        ARGS["primitive_refs"],
        workflow_name=ARGS["workflow_name"],
        trigger_event=ARGS["trigger_event"],
        runtime_inputs=ARGS["runtime_inputs"],
    )
    validation = validate_business_workflow_definition(definition)
    simulation = simulate_build(definition)
    return definition, validation, simulation


def main():
    definition, validation, simulation = build()
    out = Path(__file__).resolve().parent / "workflow.json"
    out.write_text(json.dumps(definition, indent=2, sort_keys=True), encoding="utf-8")
    digest = definition_digest(definition)
    report = {{
        "schema": "{WORKFLOW_BUILD_SANDBOX_REPORT_SCHEMA}",
        "sdk_version": SDK_VERSION,
        "definition_digest": digest,
        "digest_matches": digest == EXPECTED_DIGEST,
        "valid": bool(validation.get("valid")),
        "error_count": int(validation.get("error_count") or 0),
        "simulation_passed": bool(simulation.get("passed")),
        "side_effects": simulation.get("side_effects"),
        "step_count": len(definition.get("steps") or []),
    }}
    print("LIGHTBULB_BUILD_REPORT " + json.dumps(report, sort_keys=True))
    ok = report["valid"] and report["simulation_passed"] and report["digest_matches"]
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
'''
    test_script = f'''"""Checks for the generated workflow build. Run: python -m pytest -q {TEST_SCRIPT_PATH}"""
import importlib.util
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "build_workflow", Path(__file__).resolve().parent / "build_workflow.py"
)
build_workflow = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(build_workflow)


def test_definition_is_valid():
    _, validation, _ = build_workflow.build()
    assert validation["valid"], validation["errors"]


def test_simulation_has_no_side_effects_and_passes():
    _, _, simulation = build_workflow.build()
    assert simulation["side_effects"] == "none_simulation_only"
    assert simulation["passed"]


def test_consequential_steps_are_approval_gated():
    definition, _, _ = build_workflow.build()
    gated = {{step.get("primitive_ref") for step in definition["steps"] if step.get("type") == "hitl_step"}}
    for step in definition["steps"]:
        if step.get("type") == "agent_step" and step.get("requires_approval"):
            assert step.get("primitive_ref") in gated


def test_reproduces_the_reviewed_digest():
    definition, _, _ = build_workflow.build()
    assert build_workflow.definition_digest(definition) == build_workflow.EXPECTED_DIGEST
'''
    readme = (
        "# Lightbulb SDK workflow build\n\n"
        "Generated by a Lightbulb build agent from the objective below, using only\n"
        "`lightbulb-sdk` business primitives.\n\n"
        f"Objective: {str(args.get('objective') or '').strip()[:500]}\n\n"
        f"Primitives: {', '.join(args.get('primitive_refs') or [])}\n\n"
        "```bash\n"
        f"python {BUILD_SCRIPT_PATH}          # compile, validate, simulate; writes workflow.json\n"
        f"python -m pytest -q {TEST_SCRIPT_PATH}\n"
        "```\n\n"
        "Simulation only: nothing here calls a connector or writes anywhere. The workflow\n"
        "is saved in Lightbulb as an unpublished draft and runs only after a person\n"
        "approves it.\n"
    )
    return {BUILD_SCRIPT_PATH: build_script, TEST_SCRIPT_PATH: test_script, README_PATH: readme}


def simulate_build(definition: Mapping[str, Any]) -> Dict[str, Any]:
    """Run the three review simulations for a compiled definition."""
    return _simulate_scenarios(definition)


def build_workflow_package(
    objective: str,
    *,
    primitive_refs: Optional[Iterable[str]] = None,
    workflow_name: Optional[str] = None,
    trigger_event: Optional[str] = None,
) -> Dict[str, Any]:
    """Author, validate and simulate a workflow build for review.

    Returns a ``lightbulb.workflow_build_package.v1`` dict. ``status`` is
    ``ready_for_review`` only when the definition is valid and every
    simulation passed; otherwise ``rejected`` with the reasons. The package
    is never published or executed here.
    """
    from lightbulb.business_primitives import (
        WorkflowExecutorUnavailableError,
        UnknownWorkflowPrimitiveError,
        validate_business_workflow_definition,
    )

    clean_objective = " ".join(str(objective or "").split())
    if not clean_objective:
        raise ValueError("objective is required")
    clean_objective = clean_objective[:2000]
    selection = select_primitives(clean_objective, primitive_refs)
    refs = selection["primitive_refs"]
    base: Dict[str, Any] = {
        "schema": WORKFLOW_BUILD_PACKAGE_SCHEMA,
        "sdk_version": _SDK_VERSION,
        "objective": clean_objective,
        "selection": selection,
        "labels": ["sdk_authored", "simulation_only", "draft_not_published"],
        "side_effects": "none",
    }
    if not refs:
        base.update(
            {
                "status": "rejected",
                "reasons": ["no composable business primitive matches this objective"],
            }
        )
        return base

    name = (str(workflow_name or "").strip() or None)
    trigger = (str(trigger_event or "").strip() or None)
    runtime_inputs: List[str] = []
    try:
        definition = compile_with_runtime_inputs(
            clean_objective, refs, workflow_name=name, trigger_event=trigger
        )
        simulation = _simulate_scenarios(definition)
        for _ in range(MAX_INPUT_ROUNDS):
            missing = [
                field
                for field in _missing_fields(simulation["scenarios"]["all_gates_approved"])
                if field not in runtime_inputs
            ]
            if not missing:
                break
            runtime_inputs.extend(missing)
            definition = compile_with_runtime_inputs(
                clean_objective,
                refs,
                workflow_name=name,
                trigger_event=trigger,
                runtime_inputs=runtime_inputs,
            )
            simulation = _simulate_scenarios(definition)
    except (UnknownWorkflowPrimitiveError, WorkflowExecutorUnavailableError, ValueError) as exc:
        base.update({"status": "rejected", "reasons": [str(exc)]})
        return base

    validation = validate_business_workflow_definition(definition)
    digest = definition_digest(definition)
    args = _build_args(clean_objective, refs, name, trigger, runtime_inputs)
    reasons: List[str] = []
    if not validation.get("valid"):
        reasons.append("the compiled definition failed SDK validation")
    if not simulation.get("passed"):
        reasons.append("the simulation did not complete within its approval gates")
    base.update(
        {
            "status": "ready_for_review" if not reasons else "rejected",
            "reasons": reasons,
            "workflow_name": definition.get("name"),
            "workflow_key": definition.get("workflow_key"),
            "primitive_refs": refs,
            "runtime_inputs": runtime_inputs,
            "definition": definition,
            "definition_digest": digest,
            "validation": validation,
            "simulation": simulation,
            "build_args": args,
            "source_files": build_source_files(args, digest),
        }
    )
    return base


def designer_draft_payload(package: Mapping[str, Any]) -> Dict[str, Any]:
    """Project a ready package onto the Workflow Designer draft request body."""
    from lightbulb.client import _workflow_author_payload

    if package.get("status") != "ready_for_review":
        raise ValueError("only a ready_for_review package can become a draft")
    return _workflow_author_payload(
        package["definition"],
        prompt=str(package.get("objective") or ""),
        change_notes="sdk:compose Authored by a Lightbulb build agent with lightbulb-sdk; awaiting review.",
    )


EXAMPLE_URL_PLACEHOLDER = "{{LIGHTBULB_URL}}"
EXAMPLE_COMPANY_PLACEHOLDER = "{{COMPANY_ID}}"

_CONNECT_EXAMPLE = '''"""Sign in to Lightbulb from Python and check which company you are working in."""
from lightbulb import LightbulbClient
from lightbulb.auth import device_login
from lightbulb.token_cache import load_cached_token, save_cached_token

LIGHTBULB_URL = "{{LIGHTBULB_URL}}"
COMPANY_ID = "{{COMPANY_ID}}"

auth = load_cached_token(LIGHTBULB_URL)
if auth is None:
    # Opens your browser; approve the code on the Lightbulb device sign-in page.
    auth, expires_in = device_login(LIGHTBULB_URL, client_id="lightbulb-cli")
    save_cached_token(LIGHTBULB_URL, auth, expires_in=expires_in)

client = LightbulbClient(LIGHTBULB_URL, auth=auth)
client.active_company_id = COMPANY_ID
print(client.whoami())
'''

_FIND_EXAMPLE = '''"""Find the business primitives that fit a task. Runs offline."""
from lightbulb.business_primitives import list_business_primitives, recommend_business_primitives

for row in recommend_business_primitives("qualify new leads and email them a reply", limit=5):
    print(row["primitive_ref"], "-", row["title"], "(approval)" if row["approval_required"] else "")

print("Composable into a workflow draft:")
for row in list_business_primitives(include_inputs=False):
    if row["backbone_fallback_available"]:
        print(" ", row["primitive_ref"])
'''

_COMPOSE_EXAMPLE = '''"""Compose, validate and simulate a workflow. Runs offline: no network, no live writes."""
from lightbulb.business_primitives import (
    compile_business_workflow_definition,
    simulate_business_workflow,
    validate_business_workflow_definition,
)

definition = compile_business_workflow_definition(
    "When a new lead arrives, qualify it and email them a reply",
    primitive_ids=["crm.qualify_lead", "communication.write_email"],
)
validation = validate_business_workflow_definition(definition)
print("valid:", validation["valid"], validation["errors"])

gated = simulate_business_workflow(definition)
print("without approval:", gated["status"])  # stops at the email approval gate
approved = simulate_business_workflow(
    definition, approvals={ref: True for ref in definition["primitive_refs"]}
)
print("with approval:", approved["status"], approved["side_effects"])
'''

_DRAFT_EXAMPLE = '''"""Save a validated workflow as an unpublished draft for review in Lightbulb."""
from lightbulb import LightbulbClient
from lightbulb.business_primitives import compile_business_workflow_definition
from lightbulb.token_cache import load_cached_token

LIGHTBULB_URL = "{{LIGHTBULB_URL}}"
COMPANY_ID = "{{COMPANY_ID}}"

auth = load_cached_token(LIGHTBULB_URL)  # sign in first with `lightbulb whoami`
client = LightbulbClient(LIGHTBULB_URL, auth=auth)

definition = compile_business_workflow_definition(
    "Qualify each new lead",
    primitive_ids=["crm.qualify_lead"],
)
artifact = client.author_agentic_workflow(
    "Qualify each new lead",
    definition=definition,
    publish=False,          # never publishes; a person reviews and publishes it
    persist_draft=True,     # saves an unpublished Workflow Designer draft
    company_id=COMPANY_ID,
)
print(artifact["status"], artifact["workflowDefinitionId"], artifact["version"])
'''

_BUILD_EXAMPLE = '''"""Build the same reviewed package Lightbulb's build agents produce. Runs offline."""
from lightbulb.workflow_build import build_workflow_package

package = build_workflow_package("When a new lead arrives, qualify it and email them a reply")
print(package["status"], package["primitive_refs"])
print("simulation passed:", package["simulation"]["passed"])
print("files:", sorted(package["source_files"]))
'''


def sdk_examples() -> List[Dict[str, Any]]:
    """Copyable examples for the in-app SDK page.

    ``{{LIGHTBULB_URL}}`` and ``{{COMPANY_ID}}`` are bound by the app to the
    viewer's own install and company. ``offline`` examples make no network
    call; the SDK tests execute them.
    """
    return [
        {
            "key": "connect",
            "title": "Sign in and check your scope",
            "filename": "connect.py",
            "offline": False,
            "summary": "Browser device sign-in; the token is cached on your machine, never pasted.",
            "code": _CONNECT_EXAMPLE,
        },
        {
            "key": "find_primitives",
            "title": "Find primitives for a task",
            "filename": "find_primitives.py",
            "offline": True,
            "summary": "Rank the SDK's business primitives against a plain-language task.",
            "code": _FIND_EXAMPLE,
        },
        {
            "key": "compose_validate_simulate",
            "title": "Compose, validate and simulate a workflow",
            "filename": "compose_workflow.py",
            "offline": True,
            "summary": "Compile primitives into a workflow and dry-run it; nothing is sent anywhere.",
            "code": _COMPOSE_EXAMPLE,
        },
        {
            "key": "build_package",
            "title": "Build a reviewed workflow package",
            "filename": "build_package.py",
            "offline": True,
            "summary": "The same validated, simulated package the build agents hand you for review.",
            "needs_sdk_source": True,
            "code": _BUILD_EXAMPLE,
        },
        {
            "key": "save_draft",
            "title": "Save a draft for review",
            "filename": "save_draft.py",
            "offline": False,
            "summary": "Saves an unpublished Workflow Designer draft in your company; publishing stays with a person.",
            "code": _DRAFT_EXAMPLE,
        },
    ]


def sdk_build_surface() -> Dict[str, Any]:
    """Facts the in-app SDK surface shows, generated from this package.

    Spring ships a generated copy (``lightbulb/sdk-build-surface.v1.json``) so
    the app never states an SDK version, command or primitive that this SDK
    does not have.
    """
    return {
        "schema": SDK_BUILD_SURFACE_SCHEMA,
        "sdk_version": _SDK_VERSION,
        "distribution": SDK_DISTRIBUTION,
        "import_package": "lightbulb",
        "requires_python": ">=3.10",
        "install_command": f"pip install {SDK_DISTRIBUTION}",
        "cli_commands": {
            "lightbulb whoami": "Sign in with the browser device flow (first run) and show your identity.",
            "lightbulb list-companies": "List the companies you can select.",
            "lightbulb logout": "Clear the cached device-flow token.",
            "lightbulb mcp": "Run the MCP server over stdio for Claude Code, Codex or Cursor.",
        },
        "auth": {
            "method": "device_flow",
            "client_id": "lightbulb-cli",
            "approval_page": "/authorize/device",
            "token_cache": "~/.lightbulb/tokens/ (one file per Lightbulb URL)",
            "environment": ["LIGHTBULB_URL", "LIGHTBULB_COMPANY_ID"],
            "never_paste": ["LIGHTBULB_JWT", "LIGHTBULB_API_KEY", "LIGHTBULB_PASSWORD"],
        },
        "composable_primitives": composable_primitives(),
        "examples": sdk_examples(),
        "build_pipeline": [
            "select composable business primitives",
            "compile_business_workflow_definition",
            "validate_business_workflow_definition",
            "simulate_business_workflow (gates holding, approved, rejected)",
            "re-run the generated SDK source in the Code workspace sandbox",
            "save as an unpublished Workflow Designer draft awaiting review",
        ],
    }
