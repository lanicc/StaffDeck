"""Pin an operator-reviewed MCP grant against the local SQLite DB, or verify it offline."""

from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path

from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError
from sqlmodel import Session, create_engine

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend/src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.config import get_settings
from staffdeck_harness.capabilities.host import (
    ActivationSlot,
    CapabilityHost,
    LifecycleFence,
)
from staffdeck_harness.composition.compiler import CompositionCompiler
from staffdeck_harness.composition.sources import resolve_staff
from staffdeck_harness.contracts.errors import ModuleSdkError
from staffdeck_harness.contracts.sources import SourceContext
from staffdeck_harness.modules.registry import get_registry
from staffdeck_harness.security.mcp_parent import McpParentPolicy
from staffdeck_harness.security.profile import Guard, build_profile


def inspect_policy(db: Session, policy: McpParentPolicy, *, verify: bool) -> McpParentPolicy:
    """Resolve the real bound tools without invoking them or persisting authorization."""
    settings = get_settings()
    if settings.security_profile.upper() != "OSS_LOCAL":
        raise SystemExit("MCP parent grants require the OSS_LOCAL security profile.")
    registry = get_registry(settings)
    profile = build_profile(settings, registry=registry)
    source = SourceContext(policy.tenant_id, policy.agent_id, user_id=policy.user_id)
    staff, identity = resolve_staff(registry, db, source, profile)
    if identity.tenant_role != "member" or staff.is_overall:
        raise SystemExit("Expected an ordinary member and a non-overall employee.")
    snapshot = CompositionCompiler().compile(staff, generation=registry.generation, strict=False)
    guard = Guard("mcp.parent.check", profile)
    pinned = {}
    for step, rule in policy.steps.items():
        slot = ActivationSlot(
            snapshot,
            registry.generation,
            "policy-check",
            active_sop_id=policy.sop_id,
            active_node_id=step,
        )
        grants = [
            g
            for g in slot.grants()
            if g.scope == "sop_specific"
            and g.node_id == step
            and g.resource_type == "tool"
            and g.resource_id == rule.tool_id
            and g.resource_digest
        ]
        if len(grants) != 1:
            raise SystemExit(f"{step}: expected one matching SOP tool binding.")
        grant = grants[0]
        host = CapabilityHost(db, guard, identity, slot, LifecycleFence(registry.generation))
        descriptor = host._descriptor(grant)
        guard.require(identity, descriptor.operation, descriptor.ref)
        if descriptor.operation != "mcp.invoke/v1" or len(descriptor.related_resources) != 1:
            raise SystemExit(f"{step}: expected a saved MCP tool.")
        parent = descriptor.related_resources[0]
        expected = {
            "agent_id": policy.agent_id,
            "user_id": policy.user_id,
            "server_name": policy.server_name,
            "tool_id": rule.tool_id,
            "name": rule.name,
        }
        if parent.id != policy.server_id or parent.attributes.get("mcp_sop_child") != expected:
            raise SystemExit(
                f"{step}: check the parent, tool name, binding status and personal OAuth state."
            )
        if guard.decide(identity, descriptor.operation, parent).allowed:
            raise SystemExit(f"{step}: parent is already accessible outside the SOP.")
        if verify:
            host._authorize_descriptor(grant.operation, descriptor)
            guard.require(host._deps().security_context, descriptor.operation, parent)
        elif rule.digest is not None:
            raise SystemExit(f"{step}: supply the reviewed input without a digest.")
        pinned[step] = rule.model_copy(update={"digest": grant.resource_digest})
        print(step, "verified" if verify else "pinned", file=sys.stderr)
    return policy.model_copy(update={"steps": pinned})


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="check the configured policy")
    parser.add_argument("--db", type=Path, default=Path("/data/skill_agent_loop.db"))
    args = parser.parse_args()
    if args.verify:
        policy = McpParentPolicy.load()
        if policy is None:
            raise SystemExit("No valid STAFFDECK_MCP_PARENT_POLICY is configured.")
    else:
        try:
            policy = McpParentPolicy.model_validate_json(sys.stdin.buffer.read())
        except ValidationError:
            raise SystemExit("Invalid grant. Check the example and all required IDs.") from None
    if not args.db.is_file():
        raise SystemExit("Database missing. Supply the in-container SQLite path with --db.")
    uri = args.db.resolve().as_uri() + "?mode=ro"
    engine = create_engine("sqlite://", creator=lambda: sqlite3.connect(uri, uri=True))
    try:
        with Session(engine, autoflush=False) as db:
            result = inspect_policy(db, policy, verify=args.verify)
    except ModuleSdkError as exc:
        raise SystemExit(f"Authorization check failed ({exc.code}).") from None
    except (SQLAlchemyError, ValueError, OSError) as exc:
        # Database errors can contain parameters with private resource configuration.
        raise SystemExit(f"Read-only check failed ({type(exc).__name__}).") from None
    if not args.verify:
        print(result.model_dump_json(indent=2))


if __name__ == "__main__":
    main()
