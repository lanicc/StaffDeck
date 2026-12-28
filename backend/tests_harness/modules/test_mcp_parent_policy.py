"""The runtime must check the parent on both tool discovery and real dispatch."""

from __future__ import annotations

from dataclasses import replace
from unittest.mock import Mock

import pytest

from app.agents.branching import ensure_private_resource_binding
from app.db.models import AgentProfile, ChatSession, MCPServer, Skill, Tool, User
from app.tools.mcp_oauth_store import mark_disconnected, save_credentials
from staffdeck_harness.capabilities.host import ActivationSlot, CapabilityHost, LifecycleFence
from staffdeck_harness.capabilities.testing import test_saved_tool as run_saved_tool
from staffdeck_harness.composition.compiler import CompositionCompiler
from staffdeck_harness.composition.staff import project_staff
from staffdeck_harness.contracts.invocation import InvocationContext
from staffdeck_harness.modules.registry import install_registry
from staffdeck_harness.security.oss_local import build_oss_local_profile
from staffdeck_harness.security.profile import Guard


@pytest.fixture
def deployment(db, registry):
    install_registry(registry)
    employee = db.get(AgentProfile, "a1")
    employee.metadata_json = {"owner_user_id": "admin", "published_to_gallery": True}
    db.add_all(
        [
            User(id="u2", username="bob", password_hash="fixture", tenant_id="t1"),
            ChatSession(id="session", tenant_id="t1", agent_id="a1", user_id="u1"),
            MCPServer(id="srv", name="mcphub", tenant_id="t1", url="https://example.invalid/mcp"),
            Skill(
                id="s1",
                tenant_id="t1",
                skill_id="intake",
                name="Intake",
                status="published",
                content_json={
                    "steps": [
                        {"step_id": "verify", "capability_refs": {"tool_ids": ["lookup"]}},
                        {"step_id": "next", "capability_refs": {"tool_ids": ["other"]}},
                    ]
                },
            ),
        ]
    )
    for leaf in ("lookup", "other", "unrelated"):
        db.add(
            Tool(
                id=leaf,
                tenant_id="t1",
                name=f"mcphub.{leaf}",
                method="POST",
                url=f"mcp://mcphub/{leaf}",
                tool_type="mcp",
                mcp_server_id="srv",
                config_json={"tool": leaf},
            )
        )
        ensure_private_resource_binding(db, "t1", "a1", "tool", leaf)
    ensure_private_resource_binding(db, "t1", "a1", "skill", "s1")
    db.commit()


def _host(db, *, user="u1", channel="web", sop="intake", step="verify"):
    profile = build_oss_local_profile()
    ctx = profile.identity.from_user(db.get(User, user), channel=channel)
    snapshot = CompositionCompiler().compile(project_staff(db, "t1", "a1"))
    slot = ActivationSlot(snapshot, 0, "turn", active_sop_id=sop, active_node_id=step)
    return CapabilityHost(db, Guard("test", profile), ctx, slot, LifecycleFence(0))


def _visible(host):
    return {item["id"] for item in host.describe("tool")["items"] if item["id"] != "lark_cli"}


def _invoke(host, tool):
    ctx = InvocationContext(
        "t1",
        "a1",
        "u1",
        "session",
        "turn",
        "web",
        task_frame_id="frame",
        step_id=host.slot.active_node_id,
    )
    return host.invoke_proxy("tool_invoke", {"tool_id": tool, "arguments": {}}, ctx)[0]


def test_members_inherit_only_the_active_steps_mcphub_tools(db, deployment, monkeypatch):
    transport = Mock(return_value={"status": "found"})
    monkeypatch.setattr("app.tools.tool_executor.execute_mcp_tool", transport)
    host = _host(db)
    assert _visible(host) == {"lookup"}
    assert _visible(_host(db, step="next")) == {"other"}
    assert _visible(_host(db, step=None)) == set()
    assert _visible(_host(db, step="unknown")) == set()
    assert _visible(_host(db, sop="elsewhere")) == set()
    assert _visible(_host(db, user="u2")) == {"lookup"}
    assert _visible(_host(db, channel="wecom")) == {"lookup"}
    assert _visible(_host(db, user="admin")) == {"lookup", "other", "unrelated"}
    denied = _invoke(host, "unrelated")
    assert not denied.success and denied.error["code"] == "PERMISSION_DENIED"
    transport.assert_not_called()
    assert _invoke(host, "lookup").success
    transport.assert_called_once()
    assert transport.call_args.kwargs["tool_name"] == "lookup"


def test_chat_uses_general_bindings_only(db, deployment, monkeypatch):
    db.get(Tool, "other").capability_scope = "sop_specific"
    db.commit()
    transport = Mock(return_value={"status": "found"})
    monkeypatch.setattr("app.tools.tool_executor.execute_mcp_tool", transport)
    chat = _host(db, step=None, sop=None)
    assert _visible(chat) == {"lookup", "unrelated"}
    assert _visible(_host(db, step="next")) == {"other"}
    assert _invoke(chat, "lookup").success
    transport.assert_called_once()
    assert not _invoke(chat, "other").success
    transport.assert_called_once()


def test_saved_tool_requires_staff_access_and_an_active_child(
    db, deployment, registry, monkeypatch
):
    transport = Mock(return_value={"status": "found"})
    monkeypatch.setattr("app.tools.tool_executor.execute_mcp_tool", transport)
    profile = build_oss_local_profile()

    def run(tool_id):
        return run_saved_tool(
            db,
            registry=registry,
            profile=profile,
            tenant_id="t1",
            agent_id="a1",
            user_id="u2",
            tool_id=tool_id,
            arguments={},
        )

    assert run("lookup").success
    transport.assert_called_once()
    ensure_private_resource_binding(db, "t1", "a1", "tool", "lookup", "deleted")
    db.commit()
    assert not run("lookup").success
    db.get(AgentProfile, "a1").metadata_json = {"owner_user_id": "admin"}
    db.commit()
    assert not run("unrelated").success
    transport.assert_called_once()


@pytest.mark.parametrize("name", ["mcphub-other", "catalog"])
def test_other_connections_do_not_inherit_access(db, deployment, name):
    db.get(MCPServer, "srv").name = name
    for leaf in ("lookup", "other", "unrelated"):
        db.get(Tool, leaf).name = f"{name}.{leaf}"
    db.commit()
    assert not _visible(_host(db))
    assert not _visible(_host(db, step=None, sop=None))


def test_only_real_mcphub_relations_qualify(db, deployment):
    server = db.get(MCPServer, "srv")
    server.name = "MCPHub"
    tool = db.get(Tool, "lookup")
    tool.name = "MCPHub.lookup"
    db.commit()
    assert _visible(_host(db)) == {"lookup"}
    tool.config_json = {"tool": "other"}
    db.commit()
    assert not _visible(_host(db))


def test_scope_requires_exact_child_binding_and_cannot_grant_management(db, deployment):
    host = _host(db)
    tool = next(g for g in host.slot.grants() if g.resource_id == "lookup")
    parent = host._descriptor(tool).related_resources[0]
    ctx = host._resource_security_context(tool.operation, parent)
    pep = host.guard.profile.pep
    assert pep.authorize(ctx, "test", "use", parent).allowed
    assert not pep.authorize(host.security_context, "test", "use", parent).allowed
    direct = replace(parent, attributes={"enabled": True})
    assert not pep.authorize(ctx, "test", "use", direct).allowed
    for action in ("manage", "view", "edit", "share", "delete"):
        assert not pep.authorize(ctx, "test", action, parent).allowed
    for changed in (replace(parent, id="other"), replace(parent, tenant_id="other")):
        assert not pep.authorize(ctx, "test", "use", changed).allowed
    assert not pep.authorize(replace(ctx, actor_user_id="u2"), "test", "use", parent).allowed
    assert not pep.authorize(replace(ctx, agent_id="a2"), "test", "use", parent).allowed
    # A general grant, even for the exact same tool, cannot replace its SOP binding.
    host.slot.snapshot = replace(
        host.slot.snapshot,
        grants=tuple(g for g in host.slot.snapshot.grants if g.scope == "general"),
    )
    assert not _visible(host)


@pytest.mark.parametrize("status", ["inactive", "deleted"])
def test_revoking_child_binding_blocks_in_flight_step(db, deployment, monkeypatch, status):
    host = _host(db)
    assert _visible(host) == {"lookup"}
    ensure_private_resource_binding(db, "t1", "a1", "tool", "lookup", status)
    db.commit()
    transport = Mock()
    monkeypatch.setattr("app.tools.tool_executor.execute_mcp_tool", transport)
    assert not _invoke(host, "lookup").success
    transport.assert_not_called()


def test_existing_personal_oauth_access_is_preserved(db, deployment):
    save_credentials(
        db, "t1", "u1", "srv", "https://example.invalid/mcp", {"tokens": {"access_token": "fake"}}
    )
    assert _visible(_host(db)) == {"lookup", "other", "unrelated"}


def test_live_restrictions_and_config_changes_fail_closed(db, deployment, monkeypatch):
    for status in ("inactive", "deleted"):
        ensure_private_resource_binding(db, "t1", "a1", "mcp_server", "srv", status)
        db.flush()
        assert not _visible(_host(db))
        db.rollback()
    host = _host(db)
    assert _visible(host) == {"lookup"}
    db.get(MCPServer, "srv").url = "https://changed.invalid/mcp"
    db.flush()
    assert not _visible(host)
    db.rollback()
    db.get(MCPServer, "srv").enabled = False
    db.flush()
    assert not _visible(_host(db))
    db.rollback()
    db.get(Tool, "lookup").enabled = False
    db.flush()
    assert not _visible(_host(db))
    db.rollback()
    host = _host(db)
    assert _visible(host) == {"lookup"}
    save_credentials(db, "t1", "u1", "srv", "https://example.invalid/mcp", {"pending": True})
    assert not _visible(host)
    mark_disconnected(db, "t1", "u1", "srv")
    transport = Mock()
    monkeypatch.setattr("app.tools.tool_executor.execute_mcp_tool", transport)
    assert not _visible(host)
    assert not _invoke(host, "lookup").success
    transport.assert_not_called()
